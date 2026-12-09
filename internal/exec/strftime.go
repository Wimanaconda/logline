// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Strftime formats t with the C and Splunk directives: %Y %y %m %d %e %H
// %I %M %S %p %b %h %B %a %A %j %z %Z %s %N %3N %6N %9N %Q %f %F %T %R
// %r %c and %%. Anything else passes through as written.
func Strftime(t time.Time, format string) string {
	var sb strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != '%' || i+1 >= len(format) {
			sb.WriteByte(format[i])
			continue
		}
		i++
		c := format[i]
		// %3N, %6N and %9N name a number of fraction digits.
		if (c == '3' || c == '6' || c == '9') && i+1 < len(format) && format[i+1] == 'N' {
			i++
			digits := int(c - '0')
			sb.WriteString(fmt.Sprintf("%09d", t.Nanosecond())[:digits])
			continue
		}
		switch c {
		case 'Y':
			sb.WriteString(fmt.Sprintf("%04d", t.Year()))
		case 'y':
			sb.WriteString(fmt.Sprintf("%02d", t.Year()%100))
		case 'm':
			sb.WriteString(fmt.Sprintf("%02d", int(t.Month())))
		case 'd':
			sb.WriteString(fmt.Sprintf("%02d", t.Day()))
		case 'e':
			sb.WriteString(fmt.Sprintf("%2d", t.Day()))
		case 'H':
			sb.WriteString(fmt.Sprintf("%02d", t.Hour()))
		case 'I':
			h := t.Hour() % 12
			if h == 0 {
				h = 12
			}
			sb.WriteString(fmt.Sprintf("%02d", h))
		case 'M':
			sb.WriteString(fmt.Sprintf("%02d", t.Minute()))
		case 'S':
			sb.WriteString(fmt.Sprintf("%02d", t.Second()))
		case 'p':
			if t.Hour() < 12 {
				sb.WriteString("AM")
			} else {
				sb.WriteString("PM")
			}
		case 'b', 'h':
			sb.WriteString(t.Month().String()[:3])
		case 'B':
			sb.WriteString(t.Month().String())
		case 'a':
			sb.WriteString(t.Weekday().String()[:3])
		case 'A':
			sb.WriteString(t.Weekday().String())
		case 'j':
			sb.WriteString(fmt.Sprintf("%03d", t.YearDay()))
		case 'z':
			sb.WriteString(t.Format("-0700"))
		case 'Z':
			sb.WriteString(t.Format("MST"))
		case 's':
			sb.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'N':
			sb.WriteString(fmt.Sprintf("%09d", t.Nanosecond()))
		case 'Q':
			sb.WriteString(fmt.Sprintf("%03d", t.Nanosecond()/1e6))
		case 'f':
			sb.WriteString(fmt.Sprintf("%06d", t.Nanosecond()/1e3))
		case 'F':
			sb.WriteString(Strftime(t, "%Y-%m-%d"))
		case 'T':
			sb.WriteString(Strftime(t, "%H:%M:%S"))
		case 'R':
			sb.WriteString(Strftime(t, "%H:%M"))
		case 'r':
			sb.WriteString(Strftime(t, "%I:%M:%S %p"))
		case 'c':
			sb.WriteString(Strftime(t, "%a %b %e %H:%M:%S %Y"))
		case '%':
			sb.WriteByte('%')
		default:
			sb.WriteByte('%')
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// Strptime parses s by the directives Strftime writes, in loc unless the
// text carries an offset (%z, %Z) or an epoch (%s). Fields not given are
// 1970-01-01 00:00:00. It reports false on a mismatch or trailing text.
func Strptime(s, format string, loc *time.Location) (time.Time, bool) {
	p := &strptimeParser{s: s, loc: loc, year: 1970, month: 1, day: 1}
	if !p.parse(format) || p.pos != len(s) {
		return time.Time{}, false
	}
	return p.time(), true
}

type strptimeParser struct {
	s   string
	pos int
	loc *time.Location

	year, month, day     int
	hour, minute, second int
	nanos                int
	pm                   int // 0 unknown, 1 AM, 2 PM
	offset               *int
	epoch                *float64
	yearDay              int
}

func (p *strptimeParser) parse(format string) bool {
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c != '%' || i+1 >= len(format) {
			if !p.literal(c) {
				return false
			}
			continue
		}
		i++
		c = format[i]
		if (c == '3' || c == '6' || c == '9') && i+1 < len(format) && format[i+1] == 'N' {
			i++
			n, ok := p.digits(int(c-'0'), int(c-'0'))
			if !ok {
				return false
			}
			p.nanos = n * pow10(9-int(c-'0'))
			continue
		}
		var ok bool
		switch c {
		case 'Y':
			p.year, ok = p.digits(4, 4)
		case 'y':
			var y int
			if y, ok = p.digits(2, 2); ok {
				if y < 69 {
					p.year = 2000 + y
				} else {
					p.year = 1900 + y
				}
			}
		case 'm':
			p.month, ok = p.digits(1, 2)
		case 'd':
			p.day, ok = p.digits(1, 2)
		case 'e':
			if p.pos < len(p.s) && p.s[p.pos] == ' ' {
				p.pos++
			}
			p.day, ok = p.digits(1, 2)
		case 'H':
			p.hour, ok = p.digits(1, 2)
		case 'I':
			p.hour, ok = p.digits(1, 2)
		case 'M':
			p.minute, ok = p.digits(1, 2)
		case 'S':
			p.second, ok = p.digits(1, 2)
		case 'p':
			ok = p.ampm()
		case 'b', 'h':
			p.month, ok = p.name(monthNames, 3)
		case 'B':
			p.month, ok = p.name(monthNames, 0)
		case 'a':
			_, ok = p.name(dayNames, 3)
		case 'A':
			_, ok = p.name(dayNames, 0)
		case 'j':
			p.yearDay, ok = p.digits(1, 3)
		case 'z', 'Z':
			ok = p.zone()
		case 's':
			ok = p.epochSeconds()
		case 'N':
			var n int
			if n, ok = p.digits(1, 9); ok {
				p.nanos = n
			}
		case 'Q':
			var n int
			if n, ok = p.digits(3, 3); ok {
				p.nanos = n * 1e6
			}
		case 'f':
			var n int
			if n, ok = p.digits(6, 6); ok {
				p.nanos = n * 1e3
			}
		case 'F':
			ok = p.parse("%Y-%m-%d")
		case 'T':
			ok = p.parse("%H:%M:%S")
		case 'R':
			ok = p.parse("%H:%M")
		case 'r':
			ok = p.parse("%I:%M:%S %p")
		case 'c':
			ok = p.parse("%a %b %e %H:%M:%S %Y")
		case '%':
			ok = p.literal('%')
		default:
			ok = p.literal('%') && p.literal(c)
		}
		if !ok {
			return false
		}
	}
	return true
}

func (p *strptimeParser) literal(c byte) bool {
	if p.pos >= len(p.s) || p.s[p.pos] != c {
		return false
	}
	p.pos++
	return true
}

// digits reads between min and max decimal digits.
func (p *strptimeParser) digits(min, max int) (int, bool) {
	start := p.pos
	for p.pos < len(p.s) && p.pos-start < max && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
		p.pos++
	}
	if p.pos-start < min {
		return 0, false
	}
	n, err := strconv.Atoi(p.s[start:p.pos])
	return n, err == nil
}

var monthNames = []string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
var dayNames = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// name reads a month or weekday name, the full one or its first three
// letters (abbrev 3), case-insensitively, and returns its 1-based index.
func (p *strptimeParser) name(names []string, abbrev int) (int, bool) {
	rest := strings.ToLower(p.s[p.pos:])
	for i, n := range names {
		full := strings.ToLower(n)
		if abbrev == 0 && strings.HasPrefix(rest, full) {
			p.pos += len(full)
			return i + 1, true
		}
		if strings.HasPrefix(rest, full[:3]) {
			if abbrev == 0 {
				continue
			}
			p.pos += 3
			return i + 1, true
		}
	}
	return 0, false
}

func (p *strptimeParser) ampm() bool {
	rest := strings.ToUpper(p.s[p.pos:])
	switch {
	case strings.HasPrefix(rest, "AM"):
		p.pm = 1
	case strings.HasPrefix(rest, "PM"):
		p.pm = 2
	default:
		return false
	}
	p.pos += 2
	return true
}

// zone reads an offset: Z, +hhmm, +hh:mm, +hh, or UTC/GMT.
func (p *strptimeParser) zone() bool {
	rest := p.s[p.pos:]
	upper := strings.ToUpper(rest)
	for _, z := range []string{"UTC", "GMT", "Z"} {
		if strings.HasPrefix(upper, z) {
			p.pos += len(z)
			zero := 0
			p.offset = &zero
			return true
		}
	}
	if rest == "" || (rest[0] != '+' && rest[0] != '-') {
		return false
	}
	sign := 1
	if rest[0] == '-' {
		sign = -1
	}
	p.pos++
	h, ok := p.digits(2, 2)
	if !ok {
		return false
	}
	m := 0
	if p.pos < len(p.s) && p.s[p.pos] == ':' {
		p.pos++
		if m, ok = p.digits(2, 2); !ok {
			return false
		}
	} else if p.pos+2 <= len(p.s) && isDigit(p.s[p.pos]) && isDigit(p.s[p.pos+1]) {
		m, _ = p.digits(2, 2)
	}
	off := sign * (h*3600 + m*60)
	p.offset = &off
	return true
}

func (p *strptimeParser) epochSeconds() bool {
	start := p.pos
	if p.pos < len(p.s) && (p.s[p.pos] == '-' || p.s[p.pos] == '+') {
		p.pos++
	}
	for p.pos < len(p.s) && (isDigit(p.s[p.pos]) || p.s[p.pos] == '.') {
		p.pos++
	}
	f, err := strconv.ParseFloat(p.s[start:p.pos], 64)
	if err != nil {
		return false
	}
	p.epoch = &f
	return true
}

func (p *strptimeParser) time() time.Time {
	if p.epoch != nil {
		return epochTime(*p.epoch).In(p.loc)
	}
	hour := p.hour
	switch p.pm {
	case 1:
		if hour == 12 {
			hour = 0
		}
	case 2:
		if hour < 12 {
			hour += 12
		}
	}
	loc := p.loc
	if p.offset != nil {
		loc = time.FixedZone("", *p.offset)
	}
	if p.yearDay > 0 {
		return time.Date(p.year, 1, 1, hour, p.minute, p.second, p.nanos, loc).AddDate(0, 0, p.yearDay-1)
	}
	return time.Date(p.year, time.Month(p.month), p.day, hour, p.minute, p.second, p.nanos, loc)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func pow10(n int) int {
	out := 1
	for ; n > 0; n-- {
		out *= 10
	}
	return out
}
