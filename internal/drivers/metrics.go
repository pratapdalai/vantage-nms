package drivers

import (
	"context"

	"github.com/pratapdalai/vantage-nms/internal/snmpx"
)

// Source is the subset of an SNMP client the metric evaluator needs. Narrowing it to
// an interface keeps the evaluator testable without a live device.
type Source interface {
	GetOne(ctx context.Context, oid string) (snmpx.Value, error)
	WalkColumn(ctx context.Context, oid string) (map[string]snmpx.Value, error)
}

// Reading is one evaluated metric.
type Reading struct {
	Name  string
	Value float64
}

// EvaluateMetrics applies the driver's metric specs against a device.
//
// Failures are silent by design: a missing vendor OID is the normal case, not an
// error. A Catalyst does not answer Juniper OIDs, and an old image may not answer the
// current CPU OID at all — which is exactly what FallbackOIDs exist for. Treating
// these as errors would make every poll of every device look broken.
func (d *Driver) EvaluateMetrics(ctx context.Context, src Source) []Reading {
	out := make([]Reading, 0, len(d.Metrics))
	for _, spec := range d.Metrics {
		v, ok := evaluateOne(ctx, src, spec)
		if !ok {
			continue
		}
		if spec.Scale != 0 {
			v *= spec.Scale
		}
		if spec.Max > 0 && v > spec.Max {
			// An agent reporting 6500% CPU is lying; clamp rather than store a value
			// that will trip every threshold rule.
			v = spec.Max
		}
		if v < 0 {
			continue
		}
		out = append(out, Reading{Name: spec.Name, Value: v})
	}
	return out
}

func evaluateOne(ctx context.Context, src Source, spec MetricSpec) (float64, bool) {
	switch spec.Kind {
	case KindScalar:
		for _, oid := range append([]string{spec.OID}, spec.FallbackOIDs...) {
			if oid == "" {
				continue
			}
			if v, err := src.GetOne(ctx, oid); err == nil {
				if f, ok := v.Float(); ok {
					return f, true
				}
			}
		}
		return 0, false

	case KindTableMax, KindTableAvg, KindTableFirst:
		for _, oid := range append([]string{spec.OID}, spec.FallbackOIDs...) {
			if oid == "" {
				continue
			}
			rows, err := src.WalkColumn(ctx, oid)
			if err != nil || len(rows) == 0 {
				continue
			}
			if f, ok := reduce(rows, spec.Kind); ok {
				return f, true
			}
		}
		return 0, false

	case KindRatioPct:
		used, uerr := src.WalkColumn(ctx, spec.UsedOID)
		free, ferr := src.WalkColumn(ctx, spec.FreeOID)
		if uerr != nil || ferr != nil || len(used) == 0 {
			// Fall back to treating them as scalars: some platforms expose single
			// instances rather than pools.
			uv, e1 := src.GetOne(ctx, spec.UsedOID)
			fv, e2 := src.GetOne(ctx, spec.FreeOID)
			if e1 != nil || e2 != nil {
				return 0, false
			}
			u, ok1 := uv.Float()
			f, ok2 := fv.Float()
			if !ok1 || !ok2 || u+f <= 0 {
				return 0, false
			}
			return u / (u + f) * 100, true
		}

		// Sum across pools so a device with separate processor and I/O memory
		// reports one coherent figure.
		var totalUsed, totalFree float64
		for idx, uv := range used {
			u, ok := uv.Float()
			if !ok {
				continue
			}
			fv, present := free[idx]
			if !present {
				continue
			}
			f, ok := fv.Float()
			if !ok {
				continue
			}
			totalUsed += u
			totalFree += f
		}
		if totalUsed+totalFree <= 0 {
			return 0, false
		}
		return totalUsed / (totalUsed + totalFree) * 100, true
	}
	return 0, false
}

func reduce(rows map[string]snmpx.Value, kind MetricKind) (float64, bool) {
	var sum, max float64
	var n int
	first := ""

	for idx, v := range rows {
		f, ok := v.Float()
		if !ok {
			continue
		}
		if n == 0 || f > max {
			max = f
		}
		if first == "" || indexLessPublic(idx, first) {
			first = idx
		}
		sum += f
		n++
	}
	if n == 0 {
		return 0, false
	}

	switch kind {
	case KindTableMax:
		return max, true
	case KindTableAvg:
		return sum / float64(n), true
	case KindTableFirst:
		if f, ok := rows[first].Float(); ok {
			return f, true
		}
	}
	return 0, false
}

// indexLessPublic compares dotted index suffixes numerically.
func indexLessPublic(a, b string) bool {
	ap, bp := snmpx.IndexParts(a), snmpx.IndexParts(b)
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aok := snmpx.IndexInt(ap[i])
		bn, bok := snmpx.IndexInt(bp[i])
		if !aok || !bok {
			if ap[i] != bp[i] {
				return ap[i] < bp[i]
			}
			continue
		}
		if an != bn {
			return an < bn
		}
	}
	return len(ap) < len(bp)
}
