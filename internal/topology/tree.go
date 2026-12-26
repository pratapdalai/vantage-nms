package topology

import "sort"

// Tree is the computed reachability structure.
type Tree struct {
	Parent     map[int64]*int64
	Depth      map[int64]int
	RootOf     map[int64]int64
	Downstream map[int64]int
}

// BuildTree performs the breadth-first reachability walk.
//
// Extracted as a pure function so the behaviour that alert suppression depends on can
// be tested against known graphs rather than only against a live network.
//
// Guarantees:
//   - Every device appears exactly once in every map.
//   - A device unreachable from any root becomes its own root with no parent, so it
//     is never suppressed on the basis of a dependency we cannot prove.
//   - Neighbour iteration is sorted, so an equidistant topology produces the same
//     tree on every rebuild instead of reparenting devices at random.
func BuildTree(deviceIDs []int64, adj map[int64][]int64, roots []int64) Tree {
	t := Tree{
		Parent: make(map[int64]*int64, len(deviceIDs)),
		Depth:  make(map[int64]int, len(deviceIDs)),
		RootOf: make(map[int64]int64, len(deviceIDs)),
	}
	visited := make(map[int64]bool, len(deviceIDs))

	sortedRoots := append([]int64(nil), roots...)
	sort.Slice(sortedRoots, func(i, j int) bool { return sortedRoots[i] < sortedRoots[j] })

	queue := make([]int64, 0, len(deviceIDs))
	for _, r := range sortedRoots {
		if visited[r] {
			continue
		}
		visited[r] = true
		t.Parent[r] = nil
		t.Depth[r] = 0
		t.RootOf[r] = r
		queue = append(queue, r)
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		neighbours := append([]int64(nil), adj[cur]...)
		sort.Slice(neighbours, func(i, j int) bool { return neighbours[i] < neighbours[j] })

		for _, nb := range neighbours {
			if visited[nb] {
				continue
			}
			visited[nb] = true
			p := cur
			t.Parent[nb] = &p
			t.Depth[nb] = t.Depth[cur] + 1
			t.RootOf[nb] = t.RootOf[cur]
			queue = append(queue, nb)
		}
	}

	for _, id := range deviceIDs {
		if !visited[id] {
			visited[id] = true
			t.Parent[id] = nil
			t.Depth[id] = 0
			t.RootOf[id] = id
		}
	}

	t.Downstream = computeDownstream(t.Parent)
	return t
}

// Ancestors returns the chain from a device to its root, nearest first.
func (t Tree) Ancestors(id int64) []int64 {
	var out []int64
	seen := map[int64]bool{id: true}
	cur := id
	for {
		p, ok := t.Parent[cur]
		if !ok || p == nil || seen[*p] {
			return out
		}
		out = append(out, *p)
		seen[*p] = true
		cur = *p
		// A cycle in bad topology data must not hang the walk.
		if len(out) > 128 {
			return out
		}
	}
}
