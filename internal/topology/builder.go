// Package topology turns raw neighbour sightings into a link graph, and the link
// graph into the reachability dependency tree that alert suppression depends on.
//
// This is the piece that separates the product from a metric collector. An NMS that
// does not know what is behind what cannot tell a cause from a symptom, and so emits
// four hundred alerts when one core switch fails — the single most-cited complaint
// about network monitoring (research/01-COMPETITIVE-LANDSCAPE.md §H.1).
package topology

import (
	"context"
	"log/slog"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Confidence levels assigned to a resolved link, by the strength of the evidence.
const (
	// ConfidenceBidirectional: both devices reported seeing each other. This is
	// proof, not inference.
	ConfidenceBidirectional = 1.0
	// ConfidenceMgmtAddr: one side reported a management address that matches a
	// device we know.
	ConfidenceMgmtAddr = 0.85
	// ConfidenceChassisMAC: resolved by matching the advertised chassis MAC to an
	// interface in inventory.
	ConfidenceChassisMAC = 0.8
	// ConfidenceSysName: resolved by hostname alone, which duplicate or truncated
	// names can defeat.
	ConfidenceSysName = 0.6
)

// Builder resolves topology.
type Builder struct {
	st  *store.Store
	reg *drivers.Registry
	log *slog.Logger
}

// New returns a topology builder.
func New(st *store.Store, reg *drivers.Registry, log *slog.Logger) *Builder {
	return &Builder{st: st, reg: reg, log: log}
}

// Rebuild resolves links from neighbour sightings and recomputes dependencies. One at a time
// for each tenant, over all servers, and what it reads is read under the lock as well.
func (b *Builder) Rebuild(ctx context.Context, tenantID int64) (int, int, error) {
	var links, deps int
	err := b.st.WithTopologyLock(ctx, tenantID, func(lock *store.TopologyLock) error {
		var err error
		if links, err = b.resolveLinks(ctx, tenantID); err != nil {
			return err
		}
		deps, err = b.rebuildDependencies(ctx, tenantID, lock)
		return err
	})
	return links, deps, err
}

// deviceIndex is a lookup table over the inventory, built once per rebuild.
type deviceIndex struct {
	byID        map[int64]model.Device
	byHostname  map[string]int64
	bySysName   map[string]int64
	byMgmtIP    map[string]int64
	byIfMAC     map[string]int64 // interface MAC -> device id
	ifsByDevice map[int64]map[int]model.Interface
	ifIDByName  map[int64]map[string]int64
}

func (b *Builder) buildIndex(ctx context.Context, tenantID int64) (*deviceIndex, error) {
	// The index has to cover the whole estate. A neighbour sighting is resolved by
	// looking the far end up in here, so a device missing from the index is a link that
	// cannot be resolved -- and with a page limit the devices left out were simply
	// whichever ones sorted last, which is not a property anyone could have predicted
	// from the map they were shown.
	idx := &deviceIndex{
		byID:        map[int64]model.Device{},
		byHostname:  map[string]int64{},
		bySysName:   map[string]int64{},
		byMgmtIP:    map[string]int64{},
		byIfMAC:     map[string]int64{},
		ifsByDevice: map[int64]map[int]model.Interface{},
		ifIDByName:  map[int64]map[string]int64{},
	}

	// Devices first, then interfaces, as two walks rather than one walk that queries
	// per device. Interfaces used to be fetched inside this loop, which cost two
	// queries per device -- one for the ports, one for their addresses -- so the index
	// for a large estate was assembled from tens of thousands of round-trips to build
	// something the database can hand over in a handful.
	if err := b.st.EachDevice(ctx, tenantID, func(d model.Device) error {
		idx.byID[d.ID] = d
		idx.byMgmtIP[d.MgmtIP.String()] = d.ID
		if d.Hostname != "" {
			idx.byHostname[normaliseName(d.Hostname)] = d.ID
		}
		if d.SysName != "" {
			idx.bySysName[normaliseName(d.SysName)] = d.ID
		}
		// Present but empty, so a device with no ports is still a device the index
		// knows about rather than a lookup miss.
		idx.ifsByDevice[d.ID] = map[int]model.Interface{}
		idx.ifIDByName[d.ID] = map[string]int64{}
		return nil
	}); err != nil {
		return nil, err
	}

	if err := b.st.EachInterface(ctx, tenantID, func(i model.Interface) error {
		byIdx, ok := idx.ifsByDevice[i.DeviceID]
		if !ok {
			// An interface whose device the device walk did not return. Both walks are
			// snapshots taken moments apart, so discovery can create a device between
			// them; skip it and let the next rebuild pick the pair up together.
			return nil
		}
		byIdx[i.IfIndex] = i

		byName := idx.ifIDByName[i.DeviceID]
		if i.Name != "" {
			byName[strings.ToLower(i.Name)] = i.ID
		}
		if i.Alias != "" {
			byName[strings.ToLower(i.Alias)] = i.ID
		}

		if i.PhysAddr != "" {
			// A MAC maps to the lowest device id that presents it. Within one chassis
			// the same MAC often repeats across ports, which is harmless; across
			// chassis it is an anomaly, and resolving it by lowest id keeps the index
			// from depending on the order rows happen to be stored in.
			if cur, exists := idx.byIfMAC[i.PhysAddr]; !exists || i.DeviceID < cur {
				idx.byIfMAC[i.PhysAddr] = i.DeviceID
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return idx, nil
}

// resolveRemoteDevice identifies which known device a sighting refers to, returning
// the device id and how strong the evidence is.
func (idx *deviceIndex) resolveRemoteDevice(n model.Neighbor) (int64, float64, bool) {
	if n.RemoteMgmtAddr != "" {
		if id, ok := idx.byMgmtIP[n.RemoteMgmtAddr]; ok {
			return id, ConfidenceMgmtAddr, true
		}
	}
	if n.RemoteChassisID != "" {
		if id, ok := idx.byIfMAC[n.RemoteChassisID]; ok {
			return id, ConfidenceChassisMAC, true
		}
	}
	if n.RemoteSysName != "" {
		key := normaliseName(n.RemoteSysName)
		if id, ok := idx.bySysName[key]; ok {
			return id, ConfidenceSysName, true
		}
		if id, ok := idx.byHostname[key]; ok {
			return id, ConfidenceSysName, true
		}
	}
	return 0, 0, false
}

// resolveRemoteInterface maps a neighbour's advertised port to a real interface.
func (b *Builder) resolveRemoteInterface(idx *deviceIndex, remoteID int64, n model.Neighbor) *int64 {
	remote, ok := idx.byID[remoteID]
	if !ok {
		return nil
	}
	drv := b.reg.Get(remote.Platform)
	names := idx.ifIDByName[remoteID]

	// LLDP port IDs and CDP device ports are reported abbreviated far more often
	// than not, so try the normalised form as well as the raw one.
	for _, candidate := range []string{n.RemotePortID, n.RemotePortDescr} {
		if candidate == "" {
			continue
		}
		for _, form := range []string{candidate, drv.NormaliseIfName(candidate)} {
			if id, ok := names[strings.ToLower(form)]; ok {
				return &id
			}
		}
	}

	// A port ID may be a MAC rather than a name.
	if n.RemotePortID != "" {
		for ifIdx, i := range idx.ifsByDevice[remoteID] {
			_ = ifIdx
			if i.PhysAddr != "" && strings.EqualFold(i.PhysAddr, n.RemotePortID) {
				id := i.ID
				return &id
			}
		}
	}
	return nil
}

// linkKey identifies an undirected adjacency for deduplication.
type linkKey struct {
	a, b     int64
	aIf, bIf int64
}

// resolveLinks converts neighbour sightings into links.
//
// A sighting from each end of the same cable collapses into one link with
// bidirectional confidence; a sighting from only one end still produces a link, at
// lower confidence, because a one-sided LLDP neighbour is usually a real cable to a
// device whose own LLDP is disabled.
func (b *Builder) resolveLinks(ctx context.Context, tenantID int64) (int, error) {
	idx, err := b.buildIndex(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	sightings, err := b.st.ListAllNeighbors(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	type pending struct {
		link     model.Link
		seenFrom map[int64]bool
	}
	candidates := map[linkKey]*pending{}

	for _, n := range sightings {
		localDev, ok := idx.byID[n.DeviceID]
		if !ok {
			continue
		}
		remoteID, conf, ok := idx.resolveRemoteDevice(n)
		if !ok || remoteID == n.DeviceID {
			// Unknown remote, or a device seeing itself through a loop.
			continue
		}

		var localIfID *int64
		if i, ok := idx.ifsByDevice[localDev.ID][n.LocalIfIdx]; ok {
			id := i.ID
			localIfID = &id
		} else if n.LocalIfName != "" {
			// LLDP's local port number is not always the ifIndex; fall back to name.
			drv := b.reg.Get(localDev.Platform)
			names := idx.ifIDByName[localDev.ID]
			for _, form := range []string{n.LocalIfName, drv.NormaliseIfName(n.LocalIfName)} {
				if id, ok := names[strings.ToLower(form)]; ok {
					localIfID = &id
					break
				}
			}
		}

		remoteIfID := b.resolveRemoteInterface(idx, remoteID, n)

		// Normalise so A is always the lower device id; this is what lets the two
		// halves of a bidirectional sighting meet at the same map key.
		aDev, bDev := n.DeviceID, remoteID
		aIf, bIf := localIfID, remoteIfID
		if aDev > bDev {
			aDev, bDev = bDev, aDev
			aIf, bIf = bIf, aIf
		}

		key := linkKey{a: aDev, b: bDev, aIf: derefOr0(aIf), bIf: derefOr0(bIf)}
		if p, exists := candidates[key]; exists {
			p.seenFrom[n.DeviceID] = true
			if len(p.seenFrom) > 1 {
				p.link.Confidence = ConfidenceBidirectional
			} else if conf > p.link.Confidence {
				p.link.Confidence = conf
			}
			continue
		}

		candidates[key] = &pending{
			link: model.Link{
				TenantID:   tenantID,
				ADeviceID:  aDev,
				AIfID:      aIf,
				BDeviceID:  bDev,
				BIfID:      bIf,
				Layer:      model.LayerL2,
				Source:     n.Source,
				Confidence: conf,
			},
			seenFrom: map[int64]bool{n.DeviceID: true},
		}
	}

	written := 0
	for _, p := range candidates {
		if err := b.st.UpsertLink(ctx, p.link); err != nil {
			b.log.Warn("link upsert failed",
				"a", p.link.ADeviceID, "b", p.link.BDeviceID, "error", err)
			continue
		}
		written++
	}

	b.log.Debug("links resolved",
		"tenant", tenantID, "sightings", len(sightings), "links", written)
	return written, nil
}

// rebuildDependencies recomputes the reachability tree.
//
// The walk is breadth-first from the topology roots, so every device's parent is its
// next hop back toward the collector. Breadth-first matters: it yields the shortest
// path, which is the one a packet from the collector actually takes, so suppression
// blames the right device.
func (b *Builder) rebuildDependencies(ctx context.Context, tenantID int64, lock *store.TopologyLock) (int, error) {
	// Every device, and only the two fields the walk reads. A device left out of this
	// set gets no dependency row at all, which means no parent, no blast radius and no
	// suppression -- so it would be reported as a separate fault every time something
	// upstream of it broke. Under the old page limit that applied to every device past
	// the thousandth.
	nodes := make([]graphNode, 0, 256)
	err := b.st.EachDevice(ctx, tenantID, func(d model.Device) error {
		nodes = append(nodes, graphNode{ID: d.ID, Role: d.Role})
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(nodes) == 0 {
		return 0, nil
	}

	links, err := b.st.ListLinks(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	// Adjacency list.
	adj := make(map[int64][]int64, len(nodes))
	for _, l := range links {
		adj[l.ADeviceID] = append(adj[l.ADeviceID], l.BDeviceID)
		adj[l.BDeviceID] = append(adj[l.BDeviceID], l.ADeviceID)
	}

	roots, err := b.pickRoots(ctx, tenantID, nodes, adj)
	if err != nil {
		return 0, err
	}

	deviceIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		deviceIDs = append(deviceIDs, n.ID)
	}

	tree := BuildTree(deviceIDs, adj, roots)

	deps := make([]store.Dependency, 0, len(nodes))
	for _, n := range nodes {
		var rootPtr *int64
		if r := tree.RootOf[n.ID]; r != 0 {
			rr := r
			rootPtr = &rr
		}
		deps = append(deps, store.Dependency{
			DeviceID:        n.ID,
			ParentDeviceID:  tree.Parent[n.ID],
			RootDeviceID:    rootPtr,
			Depth:           tree.Depth[n.ID],
			DownstreamCount: tree.Downstream[n.ID],
		})
	}

	if err := lock.ReplaceDependencies(ctx, deps); err != nil {
		return 0, err
	}
	return len(deps), nil
}

// graphNode is all of a device that the dependency walk reads: an identity, and a role
// used only as a tie-break. Carrying just these two fields keeps a rebuild of a very
// large estate to a few megabytes instead of a copy of the whole inventory.
type graphNode struct {
	ID   int64
	Role model.DeviceRole
}

// pickRoots decides where the reachability walk starts, once per connected component.
//
// Getting this wrong silently inverts suppression. The root is what the whole tree
// hangs from, so a bad root makes the real core a leaf and the product then blames a
// casualty instead of the cause -- the one failure mode this design exists to avoid.
// It therefore prefers measured evidence to inference, in this order:
//
//  1. Roots an operator pinned. What they know about where the collector sits beats
//     anything derivable from the graph.
//  2. The centre of each connected component: the device whose furthest peer is
//     nearest, so the tree it roots is the shallowest available. Depth is exactly what
//     dependency attribution walks, and a shallower tree gives it fewer hops in which
//     to go wrong.
//  3. Degree, then role, then the lowest id -- tie-breaks, in that order.
//
// Note what is no longer trusted on its own: the model-inferred role. It used to be
// the second preference, and because discovery.inferRole reads model numbers -- which
// describe a chassis's capability, not its position -- a single mislabelled switch
// became a root. Worse, *every* core-looking device became one, so a component got as
// many roots as it had plausible chassis. A simulated campus discovered from its real
// Nexus core came back with five roots and the core sitting at depth 1 behind a
// distribution switch, with the access layer split across three separate trees.
func (b *Builder) pickRoots(ctx context.Context, tenantID int64, devs []graphNode, adj map[int64][]int64) ([]int64, error) {
	explicit, err := b.st.ListTopologyRoots(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	known := make(map[int64]bool, len(devs))
	for _, d := range devs {
		known[d.ID] = true
	}
	if len(explicit) > 0 {
		valid := make([]int64, 0, len(explicit))
		for _, id := range explicit {
			if known[id] {
				valid = append(valid, id)
			}
		}
		if len(valid) > 0 {
			return valid, nil
		}
	}

	role := make(map[int64]model.DeviceRole, len(devs))
	ids := make([]int64, 0, len(devs))
	for _, d := range devs {
		role[d.ID] = d.Role
		ids = append(ids, d.ID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	roots := make([]int64, 0, 4)
	for _, comp := range components(ids, adj, known) {
		if r := pickComponentRoot(comp, adj, known, role); r != 0 {
			roots = append(roots, r)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i] < roots[j] })
	return roots, nil
}

// components splits the devices into connected components, each sorted by id, so the
// result never depends on map iteration order. Links to devices outside the set are
// ignored: ListDevices is paged, and a half-loaded neighbour must not drag an id into
// a component that the caller cannot resolve.
func components(ids []int64, adj map[int64][]int64, known map[int64]bool) [][]int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([][]int64, 0, 4)
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		comp := []int64{}
		queue := []int64{id}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			comp = append(comp, cur)
			for _, nb := range adj[cur] {
				if !known[nb] || seen[nb] {
					continue
				}
				seen[nb] = true
				queue = append(queue, nb)
			}
		}
		sort.Slice(comp, func(i, j int) bool { return comp[i] < comp[j] })
		out = append(out, comp)
	}
	return out
}

// maxCentralityComponent caps the all-pairs walk. Eccentricity costs one breadth-first
// search per device, so O(V*E) for the component; past this size the better root does
// not justify holding up a rebuild, and degree centrality takes over.
const maxCentralityComponent = 2000

func pickComponentRoot(comp []int64, adj map[int64][]int64, known map[int64]bool, role map[int64]model.DeviceRole) int64 {
	switch len(comp) {
	case 0:
		return 0
	case 1:
		return comp[0]
	}

	inComp := make(map[int64]bool, len(comp))
	for _, id := range comp {
		inComp[id] = true
	}

	ecc := make(map[int64]int, len(comp))
	if len(comp) <= maxCentralityComponent {
		for _, id := range comp {
			ecc[id] = eccentricity(id, adj, inComp)
		}
	}

	best := comp[0]
	for _, id := range comp[1:] {
		if betterRoot(id, best, ecc, adj, role) {
			best = id
		}
	}
	return best
}

// betterRoot reports whether a is the better root of the two. Every comparison is
// total and deterministic, ending at the id, because a rebuild that reshuffles roots
// between runs would reshuffle every alert's attribution with it.
func betterRoot(a, b int64, ecc map[int64]int, adj map[int64][]int64, role map[int64]model.DeviceRole) bool {
	if ea, eb := ecc[a], ecc[b]; ea != eb {
		return ea < eb
	}
	if da, db := len(adj[a]), len(adj[b]); da != db {
		return da > db
	}
	if ra, rb := rootRolePriority(role[a]), rootRolePriority(role[b]); ra != rb {
		return ra > rb
	}
	return a < b
}

// rootRolePriority ranks roles by how plausible it is that the collector reaches the
// network through such a device. A firewall or an access switch scores zero: both
// turn up at the top of a discovery by accident, and neither should win a tie.
func rootRolePriority(r model.DeviceRole) int {
	switch r {
	case model.RoleCore:
		return 3
	case model.RoleDistribution:
		return 2
	case model.RoleWANEdge:
		return 1
	default:
		return 0
	}
}

// eccentricity is the distance from id to the device furthest from it inside its own
// component -- that is, the depth of the tree that would be rooted at id.
func eccentricity(id int64, adj map[int64][]int64, inComp map[int64]bool) int {
	dist := map[int64]int{id: 0}
	queue := []int64{id}
	far := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nb := range adj[cur] {
			if !inComp[nb] {
				continue
			}
			if _, ok := dist[nb]; ok {
				continue
			}
			dist[nb] = dist[cur] + 1
			if dist[nb] > far {
				far = dist[nb]
			}
			queue = append(queue, nb)
		}
	}
	return far
}

// computeDownstream counts, for each device, how many devices sit behind it.
func computeDownstream(parent map[int64]*int64) map[int64]int {
	children := map[int64][]int64{}
	for id, p := range parent {
		if p != nil {
			children[*p] = append(children[*p], id)
		}
	}

	out := make(map[int64]int, len(parent))
	var count func(int64, map[int64]bool) int
	count = func(id int64, seen map[int64]bool) int {
		if seen[id] {
			return 0
		}
		seen[id] = true
		total := 0
		for _, c := range children[id] {
			total += 1 + count(c, seen)
		}
		return total
	}
	for id := range parent {
		out[id] = count(id, map[int64]bool{})
	}
	return out
}

func derefOr0(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// normaliseName lowercases a hostname and strips any domain suffix, so that
// "SW1.corp.example.com" and "sw1" resolve to the same device.
func normaliseName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	return s
}
