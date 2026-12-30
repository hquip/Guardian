// Package ioc applies threat indicators to Guardian scan reports.
package ioc

import (
	"guardian/ioc/indicators"
	"guardian/model"
	"guardian/scan"
)

type Set = indicators.Set
type DB = indicators.DB
type Stats = indicators.Stats

func Parse(text string) Set { return indicators.Parse(text) }

func Annotate(res *model.ScanResult, s Set) int {
	n := indicators.Annotate(res, s)
	if res != nil && !s.Empty() {
		res.Timeline = scan.BuildTimeline(res)
		scan.Resummarize(res)
	}
	return n
}

func ApplyWhitelist(res *model.ScanResult, wl Set) int {
	n := indicators.ApplyWhitelist(res, wl)
	if res != nil && !wl.Empty() {
		res.Timeline = scan.BuildTimeline(res)
		scan.Resummarize(res)
	}
	return n
}
