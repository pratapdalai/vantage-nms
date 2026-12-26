package topology

import "testing"

// A realistic small campus:
//
//	      core1 (1) ──── core2 (2)
//	       │   │          │
//	   dist1(3) dist2(4)  │
//	    │    │     │      │
//	acc1(5) acc2(6) acc3(7)
//	                      fw(8) ── isolated(9) has no links
//
// The question the tree must answer is: if dist1 fails, which devices are victims
// rather than causes? Answer: acc1 and acc2.
func campus() (ids []int64, adj map[int64][]int64) {
	ids = []int64{1, 2, 3, 4, 5, 6, 7, 8, 9}
	adj = map[int64][]int64{
		1: {2, 3, 4},
		2: {1, 8},
		3: {1, 5, 6},
		4: {1, 7},
		5: {3},
		6: {3},
		7: {4},
		8: {2},
	}
	return ids, adj
}

func TestBuildTreeParentage(t *testing.T) {
	ids, adj := campus()
	tree := BuildTree(ids, adj, []int64{1})

	wantParent := map[int64]int64{
		2: 1, 3: 1, 4: 1,
		5: 3, 6: 3, 7: 4,
		8: 2,
	}
	for child, want := range wantParent {
		got := tree.Parent[child]
		if got == nil {
			t.Errorf("device %d: expected parent %d, got none", child, want)
			continue
		}
		if *got != want {
			t.Errorf("device %d: parent = %d, want %d", child, *got, want)
		}
	}

	if tree.Parent[1] != nil {
		t.Error("root device 1 should have no parent")
	}
	// An unlinked device must become its own root, never a suppressed dependant.
	if tree.Parent[9] != nil {
		t.Error("isolated device 9 should have no parent")
	}
	if tree.RootOf[9] != 9 {
		t.Errorf("isolated device 9 should be its own root, got %d", tree.RootOf[9])
	}
}

func TestBuildTreeDepth(t *testing.T) {
	ids, adj := campus()
	tree := BuildTree(ids, adj, []int64{1})

	want := map[int64]int{1: 0, 2: 1, 3: 1, 4: 1, 5: 2, 6: 2, 7: 2, 8: 2, 9: 0}
	for id, w := range want {
		if tree.Depth[id] != w {
			t.Errorf("device %d: depth = %d, want %d", id, tree.Depth[id], w)
		}
	}
}

func TestBuildTreeDownstreamCounts(t *testing.T) {
	ids, adj := campus()
	tree := BuildTree(ids, adj, []int64{1})

	// core1 reaches everything except the isolated device: 7 devices behind it.
	// dist1 has acc1 and acc2 behind it.
	want := map[int64]int{
		1: 7, // 2,3,4,5,6,7,8
		2: 1, // 8
		3: 2, // 5,6
		4: 1, // 7
		5: 0, 6: 0, 7: 0, 8: 0, 9: 0,
	}
	for id, w := range want {
		if tree.Downstream[id] != w {
			t.Errorf("device %d: downstream = %d, want %d", id, tree.Downstream[id], w)
		}
	}
}

func TestAncestorsGivesSuppressionChain(t *testing.T) {
	ids, adj := campus()
	tree := BuildTree(ids, adj, []int64{1})

	// This is precisely what suppression walks: acc1's fate depends on dist1, then
	// core1. If either is down, an acc1 alert is a symptom.
	got := tree.Ancestors(5)
	want := []int64{3, 1}
	if len(got) != len(want) {
		t.Fatalf("Ancestors(5) = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Ancestors(5) = %v, want %v", got, want)
		}
	}

	if a := tree.Ancestors(1); len(a) != 0 {
		t.Errorf("root should have no ancestors, got %v", a)
	}
	if a := tree.Ancestors(9); len(a) != 0 {
		t.Errorf("isolated device should have no ancestors, got %v", a)
	}
}

// Equidistant paths must resolve identically on every rebuild, or suppression
// decisions would flip between polls and operators would stop trusting them.
func TestBuildTreeIsDeterministic(t *testing.T) {
	ids := []int64{1, 2, 3, 4}
	adj := map[int64][]int64{
		1: {2, 3},
		2: {1, 4},
		3: {1, 4},
		4: {2, 3},
	}

	first := BuildTree(ids, adj, []int64{1})
	for i := 0; i < 20; i++ {
		again := BuildTree(ids, adj, []int64{1})
		for _, id := range ids {
			a, b := first.Parent[id], again.Parent[id]
			switch {
			case a == nil && b == nil:
			case a == nil || b == nil:
				t.Fatalf("run %d: device %d parent nil-ness changed", i, id)
			case *a != *b:
				t.Fatalf("run %d: device %d parent changed %d -> %d", i, id, *a, *b)
			}
		}
	}
	// Device 4 is two hops away via either 2 or 3; the lower id must win.
	if p := first.Parent[4]; p == nil || *p != 2 {
		t.Errorf("device 4 parent should deterministically be 2, got %v", p)
	}
}

// A cycle from bad topology data must not hang the ancestor walk.
func TestAncestorsHandlesCycle(t *testing.T) {
	two, three := int64(2), int64(3)
	tree := Tree{
		Parent: map[int64]*int64{1: &two, 2: &three, 3: &two},
		Depth:  map[int64]int{1: 0, 2: 1, 3: 2},
		RootOf: map[int64]int64{1: 1, 2: 1, 3: 1},
	}
	got := tree.Ancestors(1)
	if len(got) > 4 {
		t.Fatalf("cycle produced a runaway chain: %v", got)
	}
}

func TestBuildTreeMultipleRoots(t *testing.T) {
	ids, adj := campus()
	tree := BuildTree(ids, adj, []int64{1, 2})

	if tree.Parent[2] != nil {
		t.Error("device 2 was designated a root and should have no parent")
	}
	if tree.RootOf[8] != 2 {
		t.Errorf("device 8 should trace to root 2, got %d", tree.RootOf[8])
	}
	if tree.Depth[8] != 1 {
		t.Errorf("device 8 depth = %d, want 1 when 2 is a root", tree.Depth[8])
	}
}

func TestBuildTreeEmptyGraph(t *testing.T) {
	tree := BuildTree(nil, nil, nil)
	if len(tree.Parent) != 0 || len(tree.Downstream) != 0 {
		t.Error("empty graph should produce empty maps")
	}
}
