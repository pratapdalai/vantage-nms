package reporting

import (
	"fmt"
	"math"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Capacity, and the discipline of declining to answer.
//
// The useful question is not "how full is this link" -- a graph answers that -- but
// "when does somebody have to do something about it". That is a projection, and a
// projection is arithmetic that will happily produce a confident date from pure noise.
// A link whose utilisation wanders between 30% and 34% with no trend at all will, if
// you fit a line through it, yield a slope; multiply that slope out and the report says
// the link saturates on a Tuesday in March. Somebody then budgets against that date.
//
// So every projection here has to pass four tests before it is allowed to exist, and
// when it fails one the report says which. The reason is in the row, in a fixed
// vocabulary, next to where the date would have been -- because a blank cell is read as
// a bug, while "no clear trend" is read as information.
//
// The level is the 95th percentile and the rate is the trend of daily means, and that
// mixture is deliberate rather than careless. The 95th percentile is what the industry
// bills and plans against, because it ignores the brief spikes that dominate a peak
// figure. The trend has to come from daily means because a fit over a month of
// one-minute samples is dominated by the shape of a day -- every morning ramp pulls the
// line one way and every night pulls it back -- when what is being asked about is the
// direction of travel across days. Projecting a percentile forward at the mean's growth
// rate assumes the distribution keeps its shape, which is true of traffic that is
// growing by adding more of the same and false of traffic that is growing by getting
// burstier. It is stated here rather than hidden, and the peak and mean are printed
// beside the percentile so the gap between them is visible.

// Capacity is one row of a capacity report.
type Capacity struct {
	P95     float64
	Peak    float64
	Mean    float64
	Samples int64

	SlopePerDay float64
	Fit         float64
	Days        int64
	HasTrend    bool

	// DaysToThreshold is only set when Note is ProjectionDate or ProjectionBeyond.
	DaysToThreshold float64
	Note            string

	SpeedBps uint64
}

// ComputeCapacity turns one subject's statistics into one row's figures.
func ComputeCapacity(st store.CapacityStat, speedBps uint64, opts model.ReportOptions) Capacity {
	c := Capacity{
		P95:         st.P95,
		Peak:        st.Peak,
		Mean:        st.Mean,
		Samples:     st.Samples,
		SlopePerDay: st.SlopePerDay,
		Fit:         st.Fit,
		Days:        st.Days,
		HasTrend:    st.HasTrend,
		SpeedBps:    speedBps,
	}

	threshold := opts.ThresholdPct
	if threshold <= 0 {
		threshold = 80
	}
	minSamples := opts.MinSamples
	if minSamples <= 0 {
		minSamples = 200
	}
	minFit := opts.MinFit
	if minFit <= 0 {
		minFit = 0.5
	}

	switch {
	case st.Samples == 0:
		c.Note = model.ProjectionNoSample

	case st.P95 >= threshold:
		// Already there. A date is not what is wanted now and offering one would be
		// absurd; what is wanted is the row at the top of the report.
		c.Note = model.ProjectionOverCap

	case st.Samples < int64(minSamples) || st.Days < 3 || !st.HasTrend:
		// Three daily means is the floor at which a line through them means anything at
		// all, and below the sample floor the daily means are themselves too thin to
		// trust. A seven-day report on a newly discovered device lands here, which is
		// correct: nothing is yet known about where it is going.
		c.Note = model.ProjectionTooFew

	case st.SlopePerDay < -0.01:
		c.Note = model.ProjectionFalling

	case st.SlopePerDay <= 0.01:
		// Flat within a hundredth of a point a day. At that rate the threshold is
		// decades away and the arithmetic is noise amplification.
		c.Note = model.ProjectionFlat

	case st.Fit < minFit:
		// Rising, but the line does not describe the data. This is the test that stops
		// the product inventing dates, and it is the one most likely to be asked about:
		// the trend column still shows the slope, so a reader can see that a direction
		// was measured and that the report declined to extrapolate from it.
		c.Note = model.ProjectionNoFit

	default:
		days := (threshold - st.P95) / st.SlopePerDay
		if math.IsInf(days, 0) || math.IsNaN(days) || days < 0 {
			c.Note = model.ProjectionNoFit
			break
		}
		c.DaysToThreshold = round(days, 1)
		if days > 365 {
			// Still projected, still printed, but marked -- a date three years out from
			// a month of data is an extrapolation well past what the data supports, and
			// nobody plans hardware on it.
			c.Note = model.ProjectionBeyond
		} else {
			c.Note = model.ProjectionDate
		}
	}
	return c
}

// Row renders the figures into a stored report row.
//
// The sort key is the negated 95th percentile, so the one ascending ORDER BY in the
// store puts the fullest links first. A capacity report is read from the top and
// abandoned after twenty rows; the twenty that matter have to be those twenty.
func (c Capacity) Row(dev model.Device, iface *model.Interface, siteName string) model.ReportRow {
	metrics := map[string]any{
		model.ColP95:            round(c.P95, 2),
		model.ColPeak:           round(c.Peak, 2),
		model.ColMean:           round(c.Mean, 2),
		model.ColSamples:        c.Samples,
		model.ColProjectionNote: c.Note,
	}
	if c.HasTrend {
		metrics[model.ColTrendPerDay] = round(c.SlopePerDay, 3)
		metrics[model.ColFit] = round(c.Fit, 2)
	}
	if c.Note == model.ProjectionDate || c.Note == model.ProjectionBeyond {
		metrics[model.ColDaysToThresh] = c.DaysToThreshold
	}
	if c.SpeedBps > 0 {
		metrics[model.ColSpeedBps] = c.SpeedBps
	}

	id := dev.ID
	row := model.ReportRow{
		DeviceID: &id,
		Subject:  dev.Hostname,
		SiteName: siteName,
		Role:     string(dev.Role),
		SortKey:  -c.P95,
		Metrics:  metrics,
	}
	if iface != nil {
		ifID := iface.ID
		row.IfID = &ifID
		// The interface is the subject of the row, so it is what the subject column
		// says; the device is the detail. A capacity report sorted by utilisation
		// interleaves ports from every device, and a column of hostnames with the port
		// hidden in a second field is unreadable.
		row.Subject = fmt.Sprintf("%s %s", dev.Hostname, iface.Name)
		row.Detail = iface.Alias
		if row.Detail == "" {
			row.Detail = iface.Description
		}
	} else {
		row.Detail = dev.MgmtIP.String()
	}
	return row
}

// CapacitySummary is the headline of a capacity report.
//
// It counts the things somebody has to act on rather than averaging utilisation across
// an estate, which is a number with no meaning: the mean utilisation of ten thousand
// access ports is always low and always has been, and it says nothing about the four
// uplinks that are about to saturate.
func CapacitySummary(rows []Capacity, opts model.ReportOptions) map[string]any {
	threshold := opts.ThresholdPct
	if threshold <= 0 {
		threshold = 80
	}
	var (
		overThreshold int
		projected     int
		within90      int
		declined      int
		worstP95      float64
		soonest       = math.Inf(1)
	)
	for _, r := range rows {
		if r.P95 > worstP95 {
			worstP95 = r.P95
		}
		switch r.Note {
		case model.ProjectionOverCap:
			overThreshold++
		case model.ProjectionDate:
			projected++
			if r.DaysToThreshold < soonest {
				soonest = r.DaysToThreshold
			}
			if r.DaysToThreshold <= 90 {
				within90++
			}
		case model.ProjectionNoFit, model.ProjectionTooFew:
			declined++
		}
	}
	out := map[string]any{
		"subjects":       len(rows),
		"threshold_pct":  threshold,
		"over_threshold": overThreshold,
		"projected":      projected,
		"within_90_days": within90,
		// Published deliberately. How often the product declined to project is the
		// figure that says whether the projections it did offer are worth anything, and
		// hiding it would make the report look more certain than it is.
		"declined_to_project": declined,
		"worst_p95_pct":       round(worstP95, 2),
	}
	if !math.IsInf(soonest, 1) {
		out["soonest_days"] = soonest
	}
	if opts.Metric != "" {
		out["metric"] = opts.Metric
	}
	return out
}
