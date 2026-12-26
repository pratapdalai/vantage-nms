// Package discovery finds devices, identifies them, and records their interfaces,
// addresses and neighbours into the single shared inventory.
package discovery

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// TopologyBuilder resolves neighbour sightings into links and recomputes the
// dependency tree. Discovery depends on the interface rather than the package so the
// two can be tested apart.
type TopologyBuilder interface {
	Rebuild(ctx context.Context, tenantID int64) (links int, deps int, err error)
}

// Engine runs discovery jobs.
type Engine struct {
	st   *store.Store
	vlt  *vault.Vault
	reg  *drivers.Registry
	topo TopologyBuilder
	cfg  config.DiscoveryConfig
	log  *slog.Logger
}

// New builds a discovery engine.
func New(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, topo TopologyBuilder, cfg config.DiscoveryConfig, log *slog.Logger) *Engine {
	return &Engine{st: st, vlt: vlt, reg: reg, topo: topo, cfg: cfg, log: log}
}

// credential is an opened credential ready for use.
type credential struct {
	id   int64
	name string
	snmp snmpx.Credential
}

// loadCredentials opens the vault entries a job may use.
//
// Ordering matters: discovery tries credentials in turn against each unknown device,
// and a wrong SNMPv3 attempt is far more expensive than a wrong v2c one, so v2c is
// tried first.
func (e *Engine) loadCredentials(ctx context.Context, tenantID int64, ids []int64) ([]credential, error) {
	sealed, err := e.st.ListSealedCredentials(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}

	var out []credential
	for _, sc := range sealed {
		if sc.Kind != model.CredSNMPv2c && sc.Kind != model.CredSNMPv3 {
			continue
		}
		secret, err := e.vlt.Open(sc.SecretEnc)
		if err != nil {
			e.log.Warn("cannot open credential; skipping",
				"credential_id", sc.ID, "name", sc.Name, "error", err)
			continue
		}

		c := credential{id: sc.ID, name: sc.Name}
		if sc.Kind == model.CredSNMPv3 {
			c.snmp = snmpx.Credential{
				Version:   snmpx.V3,
				Username:  sc.Username,
				AuthProto: secret.AuthProto,
				AuthPass:  secret.AuthPass,
				PrivProto: secret.PrivProto,
				PrivPass:  secret.PrivPass,
			}
		} else {
			c.snmp = snmpx.Credential{Version: snmpx.V2c, Community: secret.Community}
		}
		secret.Zero()
		out = append(out, c)
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].snmp.Version == snmpx.V2c && out[j].snmp.Version != snmpx.V2c
	})

	if len(out) == 0 {
		return nil, fmt.Errorf("no usable SNMP credentials: add one before running discovery")
	}
	return out, nil
}

// probeResult is a successful identification.
type probeResult struct {
	addr   netip.Addr
	cred   credential
	client *snmpx.Client
	sys    snmpx.SystemInfo
	driver *drivers.Driver
}

// probe tries each credential against an address until one answers the system group.
func (e *Engine) probe(ctx context.Context, addr netip.Addr, creds []credential) (*probeResult, error) {
	var lastErr error
	for _, c := range creds {
		probeCtx, cancel := context.WithTimeout(ctx, e.cfg.ProbeTimeout)
		client, err := snmpx.Dial(c.snmp, snmpx.Options{
			Target:  addr,
			Timeout: e.cfg.ProbeTimeout,
			Retries: 1,
		})
		if err != nil {
			cancel()
			lastErr = err
			continue
		}

		sys, err := snmpx.CollectSystem(probeCtx, client)
		cancel()
		if err != nil || sys.Descr == "" && sys.ObjectID == "" {
			_ = client.Close()
			if err != nil {
				lastErr = err
			} else {
				lastErr = fmt.Errorf("device answered but returned an empty system group")
			}
			continue
		}

		return &probeResult{
			addr:   addr,
			cred:   c,
			client: client,
			sys:    sys,
			driver: e.reg.Identify(sys.ObjectID, sys.Descr),
		}, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("no response")
	}
	return nil, lastErr
}

// RunJob executes a discovery job to completion.
func (e *Engine) RunJob(ctx context.Context, job store.DiscoveryJob) error {
	prog := store.DiscoveryProgress{Phase: "expanding seeds"}
	publish := func() { _ = e.st.UpdateDiscoveryProgress(ctx, job.ID, prog) }
	publish()

	targets, err := ExpandSeeds(job.Seeds, ExpandOptions{
		Max: e.cfg.MaxTargets, AllowLoopback: e.cfg.AllowLoopback,
	})
	if err != nil {
		prog.Phase = "failed"
		prog.Message = err.Error()
		return e.st.FinishDiscoveryJob(ctx, job.ID, store.DiscoveryFailed, prog, err.Error())
	}
	if len(targets) == 0 {
		err := fmt.Errorf("no probe targets: seeds expanded to nothing")
		return e.st.FinishDiscoveryJob(ctx, job.ID, store.DiscoveryFailed, prog, err.Error())
	}

	creds, err := e.loadCredentials(ctx, job.TenantID, job.CredentialIDs)
	if err != nil {
		return e.st.FinishDiscoveryJob(ctx, job.ID, store.DiscoveryFailed, prog, err.Error())
	}

	prog.TargetsTotal = len(targets)
	prog.Phase = "probing"
	publish()

	e.log.Info("discovery started",
		"job", job.ID, "targets", len(targets),
		"credentials", len(creds), "max_depth", job.MaxDepth)

	var (
		mu      sync.Mutex
		visited = make(map[netip.Addr]bool, len(targets))
		queue   = append([]netip.Addr(nil), targets...)
	)
	for _, t := range targets {
		visited[t] = false
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	progDone := make(chan struct{})
	go func() {
		for {
			select {
			case <-progDone:
				return
			case <-ticker.C:
				mu.Lock()
				snapshot := prog
				mu.Unlock()
				_ = e.st.UpdateDiscoveryProgress(ctx, job.ID, snapshot)
			}
		}
	}()
	defer close(progDone)

	// Breadth-first by depth level: probe everything at this depth, collect the
	// neighbours it reveals, then probe those. This keeps the crawl bounded and makes
	// max_depth mean what an operator expects.
	for depth := 0; depth <= job.MaxDepth && len(queue) > 0; depth++ {
		mu.Lock()
		prog.CurrentDepth = depth
		prog.Phase = fmt.Sprintf("probing depth %d", depth)
		mu.Unlock()
		publish()

		next := e.probeLevel(ctx, job, creds, queue, &mu, &prog, visited)

		// Queue only addresses not already probed.
		queue = queue[:0]
		mu.Lock()
		for _, a := range next {
			if _, seen := visited[a]; !seen {
				visited[a] = false
				queue = append(queue, a)
			}
		}
		mu.Unlock()

		if len(queue) > 0 {
			mu.Lock()
			prog.TargetsTotal += len(queue)
			mu.Unlock()
		}
	}

	// Resolve adjacency sightings into links and recompute the dependency tree.
	mu.Lock()
	prog.Phase = "building topology"
	mu.Unlock()
	publish()

	if e.topo != nil {
		links, deps, err := e.topo.Rebuild(ctx, job.TenantID)
		if err != nil {
			e.log.Warn("topology rebuild failed", "job", job.ID, "error", err)
			prog.Message = "topology rebuild failed: " + err.Error()
		} else {
			prog.LinksResolved = links
			e.log.Info("topology rebuilt", "job", job.ID, "links", links, "dependencies", deps)
		}
	}

	prog.Phase = "completed"
	e.log.Info("discovery finished",
		"job", job.ID,
		"responded", prog.Responded,
		"created", prog.DevicesCreated,
		"updated", prog.DevicesUpdated,
		"interfaces", prog.InterfacesSeen,
		"neighbors", prog.NeighborsSeen,
		"links", prog.LinksResolved)

	return e.st.FinishDiscoveryJob(ctx, job.ID, store.DiscoveryDone, prog, "")
}

// probeLevel probes one depth level concurrently and returns neighbour management
// addresses discovered during it.
func (e *Engine) probeLevel(ctx context.Context, job store.DiscoveryJob, creds []credential, targets []netip.Addr, mu *sync.Mutex, prog *store.DiscoveryProgress, visited map[netip.Addr]bool) []netip.Addr {
	sem := make(chan struct{}, e.cfg.Workers)
	var wg sync.WaitGroup
	var nextMu sync.Mutex
	var next []netip.Addr

	for _, addr := range targets {
		mu.Lock()
		already := visited[addr]
		visited[addr] = true
		mu.Unlock()
		if already {
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(a netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}

			res, err := e.probe(ctx, a, creds)
			mu.Lock()
			prog.TargetsProbed++
			mu.Unlock()
			if err != nil {
				e.log.Debug("no SNMP response", "addr", a.String(), "error", err)
				return
			}
			defer res.client.Close()

			mu.Lock()
			prog.Responded++
			prog.Identified++
			mu.Unlock()

			neighborAddrs, stats, err := e.ingest(ctx, job, res)
			if err != nil {
				e.log.Warn("ingest failed", "addr", a.String(), "error", err)
				return
			}

			mu.Lock()
			if stats.created {
				prog.DevicesCreated++
			} else {
				prog.DevicesUpdated++
			}
			prog.InterfacesSeen += stats.interfaces
			prog.NeighborsSeen += stats.neighbors
			mu.Unlock()

			if len(neighborAddrs) > 0 {
				nextMu.Lock()
				next = append(next, neighborAddrs...)
				nextMu.Unlock()
			}
		}(addr)
	}

	wg.Wait()
	return next
}

type ingestStats struct {
	created    bool
	interfaces int
	neighbors  int
}

// ingest writes a probed device and everything it reports into the inventory.
func (e *Engine) ingest(ctx context.Context, job store.DiscoveryJob, res *probeResult) ([]netip.Addr, ingestStats, error) {
	var stats ingestStats
	d := res.driver

	hostname := res.sys.Name
	if hostname == "" {
		hostname = res.addr.String()
	}
	// Strip a management domain suffix so hostnames stay readable; the FQDN is still
	// recoverable from sysName in the raw record.
	if i := strings.IndexByte(hostname, '.'); i > 0 {
		hostname = hostname[:i]
	}

	// ENTITY-MIB is always worth asking for, because it is the only place a serial
	// number comes from: sysDescr carries a model on most platforms and a serial on
	// none of them.
	//
	// PreferEntityChassis decides only whether the chassis row's model name beats the
	// one parsed out of sysDescr, which is a per-vendor judgement -- FortiOS states its
	// model in sysDescr more precisely than in ENTITY-MIB. It used to gate the whole
	// lookup, so that single judgement about model names also meant FortiGates were
	// inventoried without a serial, while publishing one the whole time. A serial is
	// what an operator quotes to support and what asset management keys on; it is not
	// something to lose as a side effect of a naming preference.
	modelName := d.ExtractModel(res.sys.Descr)
	entModel, serial, _ := snmpx.CollectChassis(ctx, res.client)
	if d.Identity.PreferEntityChassis && entModel != "" {
		modelName = entModel
	}
	if modelName == "" {
		modelName = entModel
	}

	_, existErr := e.st.GetDeviceByIP(ctx, job.TenantID, res.addr)
	stats.created = existErr != nil

	credID := res.cred.id
	dev := model.Device{
		TenantID:     job.TenantID,
		SiteID:       job.SiteID,
		CredentialID: &credID,
		Hostname:     hostname,
		MgmtIP:       res.addr,
		Platform:     d.Key,
		Vendor:       d.Vendor,
		Model:        modelName,
		OSVersion:    d.ExtractOSVersion(res.sys.Descr),
		SerialNumber: serial,
		SysObjectID:  res.sys.ObjectID,
		SysDescr:     res.sys.Descr,
		SysName:      res.sys.Name,
		SysLocation:  res.sys.Location,
		Role:         inferRole(d, res.sys.Descr, modelName),
		Status:       model.StatusUp,
		Monitored:    true,
	}

	stored, err := e.st.UpsertDevice(ctx, dev)
	if err != nil {
		return nil, stats, fmt.Errorf("upsert device: %w", err)
	}
	_ = e.st.TouchCredentialUse(ctx, credID)

	// Interfaces and their addresses.
	ifRows, err := snmpx.CollectInterfaces(ctx, res.client)
	if err != nil {
		e.log.Debug("interface collection failed", "device", stored.Hostname, "error", err)
	} else {
		addrs, _ := snmpx.CollectAddresses(ctx, res.client)
		ifs := make([]model.Interface, 0, len(ifRows))
		for _, r := range ifRows {
			ifs = append(ifs, model.Interface{
				DeviceID:    stored.ID,
				TenantID:    job.TenantID,
				IfIndex:     r.IfIndex,
				Name:        r.Name,
				Alias:       r.Alias,
				Description: r.Descr,
				IfType:      r.IfType,
				PhysAddr:    r.PhysAddr,
				SpeedBps:    r.SpeedBps,
				MTU:         r.MTU,
				AdminStatus: model.IfStatusFromMIB(r.AdminStatus),
				OperStatus:  model.IfStatusFromMIB(r.OperStatus),
				Addresses:   addrs[r.IfIndex],
				Monitored:   true,
			})
		}
		if _, err := e.st.UpsertInterfaces(ctx, stored.ID, job.TenantID, ifs); err != nil {
			e.log.Warn("interface upsert failed", "device", stored.Hostname, "error", err)
		} else {
			stats.interfaces = len(ifs)
			// Addresses are written separately and only here: the poller refreshes
			// interfaces constantly without collecting addresses, so it must not be
			// in a position to decide a device has none.
			if err := e.st.ReplaceInterfaceAddresses(ctx, stored.ID, job.TenantID, addrs); err != nil {
				e.log.Warn("interface address write failed",
					"device", stored.Hostname, "error", err)
			}
		}
	}

	// Neighbours. LLDP is preferred where both are available because its port
	// identifiers are standardised; CDP fills the gap on older Cisco estates.
	var mgmtAddrs []netip.Addr
	if d.SupportsLLDP() {
		if rows, err := snmpx.CollectLLDP(ctx, res.client); err == nil && len(rows) > 0 {
			ns, addrs := toNeighbors(stored.ID, model.SourceLLDP, rows)
			if err := e.st.ReplaceNeighbors(ctx, job.TenantID, stored.ID, model.SourceLLDP, ns); err == nil {
				stats.neighbors += len(ns)
			}
			mgmtAddrs = append(mgmtAddrs, addrs...)
		}
	}
	if d.SupportsCDP() {
		if rows, err := snmpx.CollectCDP(ctx, res.client); err == nil && len(rows) > 0 {
			ns, addrs := toNeighbors(stored.ID, model.SourceCDP, rows)
			if err := e.st.ReplaceNeighbors(ctx, job.TenantID, stored.ID, model.SourceCDP, ns); err == nil {
				stats.neighbors += len(ns)
			}
			mgmtAddrs = append(mgmtAddrs, addrs...)
		}
	}

	// Routes, for path tracing. Capped because a full internet table would be
	// millions of rows and is useless for internal path analysis.
	if d.Discovery.RouteTable {
		if rows, err := snmpx.CollectRoutes(ctx, res.client, 20000); err == nil && len(rows) > 0 {
			routes := make([]model.Route, 0, len(rows))
			for _, r := range rows {
				routes = append(routes, model.Route{
					DeviceID: stored.ID,
					VRF:      "default",
					Prefix:   r.Prefix,
					NextHop:  r.NextHop,
					OutIfIdx: r.IfIndex,
					Protocol: r.Protocol,
					Metric:   r.Metric,
				})
			}
			if err := e.st.ReplaceRoutes(ctx, job.TenantID, stored.ID, routes); err != nil {
				e.log.Debug("route store failed", "device", stored.Hostname, "error", err)
			}
		}
	}

	return mgmtAddrs, stats, nil
}

// toNeighbors converts collected rows and extracts management addresses worth
// crawling to.
func toNeighbors(deviceID int64, src model.DiscoverySource, rows []snmpx.NeighborRow) ([]model.Neighbor, []netip.Addr) {
	ns := make([]model.Neighbor, 0, len(rows))
	var addrs []netip.Addr
	for _, r := range rows {
		ns = append(ns, model.Neighbor{
			DeviceID:        deviceID,
			LocalIfIdx:      r.LocalIfIndex,
			LocalIfName:     r.LocalPortID,
			Source:          src,
			RemoteChassisID: r.ChassisID,
			RemoteSysName:   r.SysName,
			RemotePortID:    r.PortID,
			RemotePortDescr: r.PortDescr,
			RemoteMgmtAddr:  r.MgmtAddr,
			RemotePlatform:  r.Platform,
			SeenAt:          time.Now(),
		})
		if r.MgmtAddr != "" {
			if a, err := netip.ParseAddr(r.MgmtAddr); err == nil && a.IsValid() {
				addrs = append(addrs, a)
			}
		}
	}
	return ns, addrs
}

// inferRole makes a first guess at a device's role from what it tells us about itself.
//
// This is deliberately a weak signal, and the operator is expected to correct it. A
// model number describes what a chassis can do, not where it sits: a C9300 is usually
// an access switch but is the core of a small site, and a fixed Nexus is a spine in
// one fabric and a top-of-rack leaf in the next. Nothing structural may rest on it --
// see topology.pickRoots, which treats role as a tie-break behind the measured graph.
//
// Two rules keep the guess from doing real damage:
//
//  1. Match model numbers, never image or platform-family names. "CAT9K_IOSXE" is in
//     the sysDescr of every Catalyst 9000, access and core alike, so keying it to core
//     labelled every C9300 access switch a core; "n9000" is likewise the image train
//     for the whole Nexus 9000 line. Both used to be matched here.
//  2. Test the specific token before the general one. A C9300's sysDescr contains the
//     family string as well as "c9300", so whichever arm runs first wins -- which is
//     why these are an ordered list and not a switch whose order is incidental.
func inferRole(d *drivers.Driver, sysDescr, modelName string) model.DeviceRole {
	hay := strings.ToLower(sysDescr + " " + modelName + " " + d.Key)
	for _, c := range roleSignatures {
		for _, tok := range c.tokens {
			if strings.Contains(hay, tok) {
				return c.role
			}
		}
	}
	return model.RoleUnknown
}

// roleSignatures is scanned in order, so earlier entries win. Function roles come
// first because a box's function really is fixed by the box -- a FortiGate is a
// firewall wherever you rack it -- while the core/distribution/access tiers below
// them are positional guesses that the topology graph is entitled to overrule.
var roleSignatures = []struct {
	role   model.DeviceRole
	tokens []string
}{
	{model.RoleFirewall, []string{
		"fortigate", "fortiwifi", "palo alto", "pan-os", "adaptive security appliance",
		"asa55", "asa5", "firepower", "fpr-", "srx", "checkpoint",
	}},
	// Wireless controllers before the switch tiers: the C9800 is a Catalyst, and the
	// 9800-CL's sysDescr is otherwise indistinguishable from an IOS-XE switch.
	{model.RoleWireless, []string{
		"wireless lan controller", "c9800", "air-ct", "aironet", "air-ap", "airespace",
	}},
	{model.RoleLoadBalancer, []string{"big-ip", "netscaler", "load balancer"}},
	{model.RoleWANEdge, []string{
		"isr", "asr1", "asr9", "asr10", "csr1000v", "catalyst 8000", "c8200", "c8300",
		"c8500", "internet router", "mx80", "mx104", "mx204", "mx240", "mx480",
		"mx960", "mx10003", "vmx", "ncs5", "7206", "4451", "4331",
	}},
	// Modular chassis and spine-class fixed switches. These are the boxes nobody puts
	// at the edge of a wiring closet, so the tier is a reasonable read of the model.
	{model.RoleCore, []string{
		"c9500", "c9600", "c6500", "c6800", "n7k", "n77", "nexus 7", "n9k-c95",
		"dcs-7300", "dcs-7500", "dcs-7800", "qfx10", "ex9200",
	}},
	// Aggregation-class: fixed data-centre switches and modular campus switches that
	// are as often distribution as they are anything else.
	{model.RoleDistribution, []string{
		"n9k", "n3k", "n5k", "n6k", "nexus", "nx-os", "c9400", "dcs-7280", "qfx5",
		"ex4600", "ex4650",
	}},
	{model.RoleAccess, []string{
		"c9200", "c9300", "c2960", "c3560", "c3750", "c3850", "ws-c2960", "ws-c3",
		"dcs-7010", "dcs-7020", "dcs-7050", "dcs-7060", "ex2300", "ex3400", "ex4300",
	}},
}
