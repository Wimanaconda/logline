// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// World is the countries a map panel draws: Natural Earth's 110 m
// outlines, the same file the browser's map uses (ui/vendor).
type World struct {
	Countries []Country
	byName    map[string]int
}

// Country is one country's name and its rings of [lon, lat].
type Country struct {
	Name  string
	Rings [][][2]float64
}

// LoadWorld reads the GeoJSON FeatureCollection.
func LoadWorld(geo []byte) (*World, error) {
	var fc struct {
		Features []struct {
			Properties struct {
				Name string `json:"name"`
			} `json:"properties"`
			Geometry struct {
				Type        string          `json:"type"`
				Coordinates json.RawMessage `json:"coordinates"`
			} `json:"geometry"`
		} `json:"features"`
	}
	if err := json.Unmarshal(geo, &fc); err != nil {
		return nil, fmt.Errorf("the world map: %w", err)
	}
	w := &World{byName: map[string]int{}}
	for _, f := range fc.Features {
		c := Country{Name: f.Properties.Name}
		switch f.Geometry.Type {
		case "Polygon":
			var rings [][][2]float64
			if err := json.Unmarshal(f.Geometry.Coordinates, &rings); err != nil {
				return nil, fmt.Errorf("the world map, %s: %w", c.Name, err)
			}
			c.Rings = rings
		case "MultiPolygon":
			var polys [][][][2]float64
			if err := json.Unmarshal(f.Geometry.Coordinates, &polys); err != nil {
				return nil, fmt.Errorf("the world map, %s: %w", c.Name, err)
			}
			for _, p := range polys {
				c.Rings = append(c.Rings, p...)
			}
		default:
			continue
		}
		w.byName[strings.ToLower(c.Name)] = len(w.Countries)
		w.Countries = append(w.Countries, c)
	}
	return w, nil
}

// countryAliases are other spellings of Natural Earth's names, as the
// browser's map takes them.
var countryAliases = map[string]string{
	"united states": "United States of America", "usa": "United States of America", "us": "United States of America", "u.s.": "United States of America",
	"uk": "United Kingdom", "great britain": "United Kingdom", "britain": "United Kingdom", "czech republic": "Czechia",
	"ivory coast": "Côte d'Ivoire", "cote d'ivoire": "Côte d'Ivoire", "republic of korea": "South Korea", "korea, republic of": "South Korea", "korea": "South Korea",
	"russian federation": "Russia", "viet nam": "Vietnam", "iran, islamic republic of": "Iran", "bosnia and herzegovina": "Bosnia and Herz.",
	"central african republic": "Central African Rep.", "democratic republic of the congo": "Dem. Rep. Congo", "dr congo": "Dem. Rep. Congo",
	"republic of the congo": "Congo", "dominican republic": "Dominican Rep.", "equatorial guinea": "Eq. Guinea", "south sudan": "S. Sudan",
	"north macedonia": "Macedonia", "eswatini": "eSwatini", "swaziland": "eSwatini", "solomon islands": "Solomon Is.", "falkland islands": "Falkland Is.",
	"western sahara": "W. Sahara", "lao pdr": "Laos", "syrian arab republic": "Syria", "turkiye": "Turkey", "türkiye": "Turkey", "holland": "Netherlands",
}

// find is the country a name means, -1 when none.
func (w *World) find(name string) int {
	k := strings.ToLower(strings.TrimSpace(name))
	if i, ok := w.byName[k]; ok {
		return i
	}
	if a, ok := countryAliases[k]; ok {
		if i, ok := w.byName[strings.ToLower(a)]; ok {
			return i
		}
	}
	return -1
}

// mapPanel draws the countries in an equirectangular projection (from
// 60 degrees south, so Antarctica does not take a third of the box), then
// points where the result has coordinates, else the countries shaded.
func (d drawer) mapPanel() {
	if d.o.World == nil {
		panic("the world map is not loaded")
	}
	b := d.b
	const south, north = -60.0, 84.0
	scale := math.Min(b.W/360, (b.H-10)/(north-south))
	ox := b.X + (b.W-360*scale)/2
	oy := b.Y + (b.H-10-(north-south)*scale)/2
	proj := func(lon, lat float64) Pt {
		lat = math.Max(south, math.Min(north, lat))
		return Pt{ox + (lon+180)*scale, oy + (north-lat)*scale}
	}
	num := d.numeric()
	find := func(key string, names ...string) string {
		if v := d.pick(key, ""); v != "" {
			return v
		}
		for _, c := range d.r.Columns {
			for _, n := range names {
				if strings.EqualFold(c, n) {
					return c
				}
			}
		}
		return ""
	}
	lat, lon := find("lat", "lat", "latitude"), find("lon", "lon", "lng", "long", "longitude")
	value := d.str("value")
	if !d.has(value) {
		value = ""
		for _, c := range d.r.Columns {
			if num[c] && c != lat && c != lon {
				value = c
				break
			}
		}
	}
	mode := d.str("mode")
	points := mode == "points" || (mode != "countries" && lat != "" && lon != "")
	fill := make([]string, len(d.o.World.Countries))
	var unknown []string
	if !points {
		country := d.pick("country", "")
		if country == "" {
			for _, c := range d.r.Columns {
				if !num[c] && c != "_time" {
					country = c
					break
				}
			}
		}
		if country == "" || value == "" {
			panic("countries need a column of country names and a number")
		}
		vals := map[int]float64{}
		hi := 1.0
		for _, r := range d.r.Rows {
			i := d.o.World.find(d.text(r[country]))
			if i < 0 {
				if s := d.text(r[country]); s != "" && s != "null" {
					unknown = append(unknown, s)
				}
				continue
			}
			f, _ := toFloat(r[value])
			vals[i] += f
			hi = math.Max(hi, vals[i])
		}
		for i, v := range vals {
			fill[i] = ramp(v / hi)
		}
	}
	for i, c := range d.o.World.Countries {
		color := fill[i]
		if color == "" {
			color = "#e3e6eb"
		}
		for _, ring := range c.Rings {
			pts := make([]Pt, len(ring))
			for k, p := range ring {
				pts[k] = proj(p[0], p[1])
			}
			d.c.Path(pts, true, color, colPanel, 0.4)
		}
	}
	if points {
		if lat == "" || lon == "" {
			panic("points need latitude and longitude columns")
		}
		vmax := 1.0
		var vs []float64
		if value != "" {
			vs = d.values(value)
			_, vmax = extent(vs)
			vmax = math.Max(vmax, 1)
		}
		for i, r := range d.r.Rows {
			la, ok1 := toFloat(r[lat])
			lo, ok2 := toFloat(r[lon])
			if !ok1 || !ok2 {
				continue
			}
			rad := 3.0
			if vs != nil {
				rad = 2.5 + 8*math.Sqrt(math.Max(0, nz(vs[i]))/vmax)
			}
			p := proj(lo, la)
			d.c.Circle(p.X, p.Y, rad, mix(colAccent, colPanel, 0.8), colPanel)
		}
	}
	if len(unknown) > 0 {
		more := ""
		if len(unknown) > 5 {
			more = fmt.Sprintf(" and %d more", len(unknown)-5)
			unknown = unknown[:5]
		}
		d.c.Text(b.X+b.W, b.Y+b.H-1, fit("Not on the map: "+strings.Join(unknown, ", ")+more, b.W, 6.5, Sans), 6.5, colMuted, End, Sans)
	}
}
