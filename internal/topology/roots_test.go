package topology

import (
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// campusAdj is the cabling of the simulated estate in internal/snmpsim: one core, two
// distribution switches with three access switches each, plus a WAN router and a
// firewall hanging off the core.
func campusAdj() (map[int64][]int64, []int64, map[int64]bool) {
	links := [][2]int64{
		{1, 2}, {1, 3}, {1, 10}, {1, 11},
		{2, 4}, {2, 6}, {2, 8},
		{3, 5}, {3, 7}, {3, 9},
	}
	adj := map[int64][]int64{}
	for _, l := range links {
		adj[l[0]] = append(adj[l[0]], l[1])
		adj[l[1]] = append(adj[l[1]], l[0])
	}
	ids := []int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	known := map[int64]bool{}
	for _, id := range ids {
		known[id] = true
	}
	return adj, ids, known
}

// TestPickComponentRootIgnoresMislabelledRoles is the regression test for the defect
// that made the real core a leaf. Role here is deliberately wrong in the way discovery
// used to get it wrong -- the access and distribution switches claim to be cores and
// the actual core claims nothing -- and the root must still come out as device 1,
// because the graph says so regardless of what the chassis names imply.
func TestPickComponentRootIgnoresMislabelledRoles(t *testing.T) {
	adj, ids, known := campusAdj()
	role := map[int64]model.DeviceRole{
		1:  model.RoleUnknown, // the real core, sysDescr said "n9000", matched nothing
		2:  model.RoleCore,    // C9300 distribution, matched "cat9k"
		3:  model.RoleCore,    // ditto
		5:  model.RoleCore,    // Arista 7050 access, matched "7050"
		7:  model.RoleCore,
		9:  model.RoleCore,
		4:  model.RoleAccess,
		6:  model.RoleAccess,
		8:  model.RoleAccess,
		10: model.RoleWANEdge,
		11: model.RoleFirewall,
	}

	comps := components(ids, adj, known)
	if len(comps) != 1 {
		t.Fatalf("connected campus split into %d components", len(comps))
	}
	if got := pickComponentRoot(comps[0], adj, known, role); got != 1 {
		t.Fatalf("root = %d, want 1 (the core); five devices falsely claim to be cores", got)
	}
}

// TestPickComponentRootShallowestTree states the actual criterion: the chosen root is
// the one whose tree is shallowest. The core reaches everything in two hops; either
// distribution switch needs three to reach the far access layer.
func TestPickComponentRootShallowestTree(t *testing.T) {
	adj, ids, _ := campusAdj()
	inComp := map[int64]bool{}
	for _, id := range ids {
		inComp[id] = true
	}
	if got := eccentricity(1, adj, inComp); got != 2 {
		t.Fatalf("eccentricity(core) = %d, want 2", got)
	}
	for _, d := range []int64{2, 3} {
		if got := eccentricity(d, adj, inComp); got != 3 {
			t.Fatalf("eccentricity(dist %d) = %d, want 3", d, got)
		}
	}

	// Degree alone cannot separate them: core, dist1 and dist2 all have four links.
	for _, d := range []int64{1, 2, 3} {
		if got := len(adj[d]); got != 4 {
			t.Fatalf("degree(%d) = %d, want 4 -- fixture no longer tests the tie", d, got)
		}
	}
}

// TestPickRootsOnePerComponent guards the second half of the defect: a component used
// to get one root per core-looking device, which split one network into several trees.
func TestPickRootsOnePerComponent(t *testing.T) {
	adj, ids, known := campusAdj()
	// A second, separate island: two devices cabled to each other and nothing else.
	adj[20] = []int64{21}
	adj[21] = []int64{20}
	ids = append(ids, 20, 21)
	known[20], known[21] = true, true

	role := map[int64]model.DeviceRole{}
	for _, id := range ids {
		role[id] = model.RoleCore // everything claims to be a core
	}

	comps := components(ids, adj, known)
	if len(comps) != 2 {
		t.Fatalf("got %d components, want 2", len(comps))
	}
	var roots []int64
	for _, c := range comps {
		roots = append(roots, pickComponentRoot(c, adj, known, role))
	}
	if len(roots) != 2 {
		t.Fatalf("got %d roots, want exactly one per component", len(roots))
	}
	if roots[0] != 1 {
		t.Fatalf("campus root = %d, want 1", roots[0])
	}
	if roots[1] != 20 {
		t.Fatalf("island root = %d, want 20 (lowest id of a symmetric pair)", roots[1])
	}
}

// TestComponentsIgnoreUnknownNeighbours covers the paging guard: ListDevices is capped,
// so a link may name a device that was not loaded. It must not pull that id into a
// component, because nothing downstream can resolve it.
func TestComponentsIgnoreUnknownNeighbours(t *testing.T) {
	adj := map[int64][]int64{1: {2, 999}, 2: {1}, 999: {1}}
	known := map[int64]bool{1: true, 2: true}
	comps := components([]int64{1, 2}, adj, known)
	if len(comps) != 1 || len(comps[0]) != 2 {
		t.Fatalf("components = %v, want one component of two known devices", comps)
	}
	if r := pickComponentRoot(comps[0], adj, known, map[int64]model.DeviceRole{}); r != 1 {
		t.Fatalf("root = %d, want 1", r)
	}
}
