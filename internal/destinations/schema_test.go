// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The validators below check a payload against each product's
// documented format, strictly: the shapes and limits of the parts
// Logline uses, and no field the format does not name. They were
// written from the public documentation:
//
//   - Slack Block Kit: https://api.slack.com/reference/block-kit/blocks,
//     .../composition-objects, .../block-elements, and the secondary
//     attachments of https://api.slack.com/reference/messaging/attachments
//   - Adaptive Cards 1.5: https://adaptivecards.io/explorer/ and the
//     Teams workflow webhook's message shape in Microsoft's "Create
//     incoming webhooks with Workflows for Microsoft Teams"
//   - PagerDuty Events API v2: https://developer.pagerduty.com/docs/events-api-v2/trigger-events/
//     and .../acknowledge-events, .../resolve-events

type checker struct{ errs []string }

func (c *checker) fail(path, format string, args ...any) {
	c.errs = append(c.errs, path+": "+fmt.Sprintf(format, args...))
}

// normalize is the payload as JSON reads it back: maps, slices,
// float64s, so the checks see what the product would.
func normalize(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func (c *checker) obj(path string, v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		c.fail(path, "not an object: %T", v)
		return map[string]any{}
	}
	return m
}

func (c *checker) arr(path string, v any) []any {
	a, ok := v.([]any)
	if !ok {
		c.fail(path, "not an array: %T", v)
	}
	return a
}

func (c *checker) str(path string, v any, min, max int) string {
	s, ok := v.(string)
	if !ok {
		c.fail(path, "not a string: %T", v)
		return ""
	}
	if n := utf8.RuneCountInString(s); n < min || (max > 0 && n > max) {
		c.fail(path, "length %d, the format allows %d to %d", n, min, max)
	}
	return s
}

func (c *checker) keys(path string, m map[string]any, allowed ...string) {
	for k := range m {
		if !slices.Contains(allowed, k) {
			c.fail(path, "field %q is not in the format", k)
		}
	}
}

func (c *checker) enum(path string, v any, fold bool, allowed ...string) {
	s, ok := v.(string)
	if !ok {
		c.fail(path, "not a string")
		return
	}
	for _, a := range allowed {
		if s == a || (fold && strings.EqualFold(s, a)) {
			return
		}
	}
	c.fail(path, "%q is not one of %s", s, strings.Join(allowed, ", "))
}

func (c *checker) boolean(path string, v any) {
	if _, ok := v.(bool); !ok {
		c.fail(path, "not a boolean")
	}
}

func (c *checker) err() error {
	if len(c.errs) == 0 {
		return nil
	}
	return fmt.Errorf("%d problems:\n  %s", len(c.errs), strings.Join(c.errs, "\n  "))
}

// ---- Slack Block Kit -------------------------------------------------------------

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func (c *checker) slackText(path string, v any, onlyPlain bool, max int) {
	t := c.obj(path, v)
	c.keys(path, t, "type", "text", "emoji", "verbatim")
	if onlyPlain {
		c.enum(path+".type", t["type"], false, "plain_text")
	} else {
		c.enum(path+".type", t["type"], false, "plain_text", "mrkdwn")
	}
	c.str(path+".text", t["text"], 1, max)
	if _, ok := t["emoji"]; ok && t["type"] != "plain_text" {
		c.fail(path, "emoji goes with plain_text only")
	}
	if _, ok := t["verbatim"]; ok && t["type"] != "mrkdwn" {
		c.fail(path, "verbatim goes with mrkdwn only")
	}
}

func (c *checker) slackBlocks(path string, v any, actionIDs map[string]bool) {
	blocks := c.arr(path, v)
	if len(blocks) == 0 || len(blocks) > 50 {
		c.fail(path, "%d blocks; a message takes 1 to 50", len(blocks))
	}
	for i, b := range blocks {
		p := fmt.Sprintf("%s[%d]", path, i)
		m := c.obj(p, b)
		if id, ok := m["block_id"]; ok {
			c.str(p+".block_id", id, 1, 255)
		}
		switch m["type"] {
		case "header":
			c.keys(p, m, "type", "text", "block_id")
			c.slackText(p+".text", m["text"], true, 150)
		case "divider":
			c.keys(p, m, "type", "block_id")
		case "section":
			c.keys(p, m, "type", "text", "fields", "block_id", "accessory")
			_, hasText := m["text"]
			_, hasFields := m["fields"]
			if !hasText && !hasFields {
				c.fail(p, "a section needs text or fields")
			}
			if hasText {
				c.slackText(p+".text", m["text"], false, 3000)
			}
			if hasFields {
				f := c.arr(p+".fields", m["fields"])
				if len(f) == 0 || len(f) > 10 {
					c.fail(p+".fields", "%d fields; 1 to 10", len(f))
				}
				for j, x := range f {
					c.slackText(fmt.Sprintf("%s.fields[%d]", p, j), x, false, 2000)
				}
			}
		case "context":
			c.keys(p, m, "type", "elements", "block_id")
			el := c.arr(p+".elements", m["elements"])
			if len(el) == 0 || len(el) > 10 {
				c.fail(p+".elements", "%d elements; 1 to 10", len(el))
			}
			for j, x := range el {
				c.slackText(fmt.Sprintf("%s.elements[%d]", p, j), x, false, 3000)
			}
		case "actions":
			c.keys(p, m, "type", "elements", "block_id")
			el := c.arr(p+".elements", m["elements"])
			if len(el) == 0 || len(el) > 25 {
				c.fail(p+".elements", "%d elements; 1 to 25", len(el))
			}
			for j, x := range el {
				q := fmt.Sprintf("%s.elements[%d]", p, j)
				btn := c.obj(q, x)
				c.keys(q, btn, "type", "text", "url", "action_id", "style", "value")
				c.enum(q+".type", btn["type"], false, "button")
				c.slackText(q+".text", btn["text"], true, 75)
				if u, ok := btn["url"]; ok {
					c.str(q+".url", u, 1, 3000)
				}
				id := c.str(q+".action_id", btn["action_id"], 1, 255)
				if actionIDs[id] {
					c.fail(q+".action_id", "%q is not unique in the message", id)
				}
				actionIDs[id] = true
				if st, ok := btn["style"]; ok {
					c.enum(q+".style", st, false, "primary", "danger")
				}
			}
		default:
			c.fail(p, "block type %v is not one Logline should send", m["type"])
		}
	}
}

// checkSlack checks a message as an incoming webhook or chat.postMessage
// takes it; bot says it carries a channel.
func checkSlack(v any, bot bool) error {
	c := &checker{}
	m := c.obj("message", normalize(v))
	allowed := []string{"text", "blocks", "attachments"}
	if bot {
		allowed = append(allowed, "channel", "thread_ts", "unfurl_links")
		c.str("message.channel", m["channel"], 1, 100)
		if ts, ok := m["thread_ts"]; ok {
			c.str("message.thread_ts", ts, 1, 40)
		}
		if u, ok := m["unfurl_links"]; ok {
			c.boolean("message.unfurl_links", u)
		}
	}
	c.keys("message", m, allowed...)
	c.str("message.text", m["text"], 1, 40000)
	ids := map[string]bool{}
	if b, ok := m["blocks"]; ok {
		c.slackBlocks("message.blocks", b, ids)
	}
	if a, ok := m["attachments"]; ok {
		atts := c.arr("message.attachments", a)
		if len(atts) == 0 || len(atts) > 100 {
			c.fail("message.attachments", "%d attachments", len(atts))
		}
		for i, x := range atts {
			p := fmt.Sprintf("message.attachments[%d]", i)
			at := c.obj(p, x)
			c.keys(p, at, "color", "fallback", "blocks")
			if col, ok := at["color"].(string); !ok || !hexColor.MatchString(col) {
				c.fail(p+".color", "not a #RRGGBB colour: %v", at["color"])
			}
			if f, ok := at["fallback"]; ok {
				c.str(p+".fallback", f, 1, 0)
			}
			c.slackBlocks(p+".blocks", at["blocks"], ids)
		}
	}
	return c.err()
}

// ---- Adaptive Card 1.5 in a Teams workflow message ----------------------------------

var (
	acSpacing = []string{"None", "Small", "Default", "Medium", "Large", "ExtraLarge", "Padding"}
	acColor   = []string{"Default", "Dark", "Light", "Accent", "Good", "Warning", "Attention"}
	acStyle   = []string{"default", "emphasis", "good", "attention", "warning", "accent"}
)

func (c *checker) acElements(path string, v any, texts *[]string) {
	for i, x := range c.arr(path, v) {
		p := fmt.Sprintf("%s[%d]", path, i)
		e := c.obj(p, x)
		if s, ok := e["spacing"]; ok {
			c.enum(p+".spacing", s, true, acSpacing...)
		}
		if s, ok := e["separator"]; ok {
			c.boolean(p+".separator", s)
		}
		switch e["type"] {
		case "TextBlock":
			c.keys(p, e, "type", "text", "wrap", "size", "weight", "color", "isSubtle", "spacing", "separator", "fontType", "maxLines", "horizontalAlignment")
			t := c.str(p+".text", e["text"], 1, 0)
			*texts = append(*texts, t)
			if s, ok := e["size"]; ok {
				c.enum(p+".size", s, true, "Default", "Small", "Medium", "Large", "ExtraLarge")
			}
			if s, ok := e["weight"]; ok {
				c.enum(p+".weight", s, true, "Default", "Lighter", "Bolder")
			}
			if s, ok := e["color"]; ok {
				c.enum(p+".color", s, true, acColor...)
			}
			if s, ok := e["fontType"]; ok {
				c.enum(p+".fontType", s, true, "Default", "Monospace")
			}
			for _, k := range []string{"wrap", "isSubtle"} {
				if s, ok := e[k]; ok {
					c.boolean(p+"."+k, s)
				}
			}
		case "Container":
			c.keys(p, e, "type", "items", "style", "bleed", "spacing", "separator")
			if s, ok := e["style"]; ok {
				c.enum(p+".style", s, true, acStyle...)
			}
			if s, ok := e["bleed"]; ok {
				c.boolean(p+".bleed", s)
			}
			c.acElements(p+".items", e["items"], texts)
		case "FactSet":
			c.keys(p, e, "type", "facts", "spacing", "separator")
			facts := c.arr(p+".facts", e["facts"])
			if len(facts) == 0 {
				c.fail(p+".facts", "a fact set needs facts")
			}
			for j, f := range facts {
				q := fmt.Sprintf("%s.facts[%d]", p, j)
				fm := c.obj(q, f)
				c.keys(q, fm, "title", "value")
				c.str(q+".title", fm["title"], 1, 0)
				c.str(q+".value", fm["value"], 0, 0)
			}
		case "Table":
			c.keys(p, e, "type", "columns", "rows", "firstRowAsHeader", "showGridLines", "gridStyle", "spacing", "separator")
			cols := c.arr(p+".columns", e["columns"])
			for j, col := range cols {
				q := fmt.Sprintf("%s.columns[%d]", p, j)
				cm := c.obj(q, col)
				c.keys(q, cm, "width", "type")
				switch w := cm["width"].(type) {
				case float64:
					if w <= 0 {
						c.fail(q+".width", "not positive")
					}
				case string:
				default:
					c.fail(q+".width", "a number or a string")
				}
			}
			for _, k := range []string{"firstRowAsHeader", "showGridLines"} {
				if s, ok := e[k]; ok {
					c.boolean(p+"."+k, s)
				}
			}
			if s, ok := e["gridStyle"]; ok {
				c.enum(p+".gridStyle", s, true, acStyle...)
			}
			for j, r := range c.arr(p+".rows", e["rows"]) {
				q := fmt.Sprintf("%s.rows[%d]", p, j)
				rm := c.obj(q, r)
				c.keys(q, rm, "type", "cells", "style")
				c.enum(q+".type", rm["type"], false, "TableRow")
				cells := c.arr(q+".cells", rm["cells"])
				if len(cells) != len(cols) {
					c.fail(q, "%d cells for %d columns", len(cells), len(cols))
				}
				for k, cl := range cells {
					qq := fmt.Sprintf("%s.cells[%d]", q, k)
					cm := c.obj(qq, cl)
					c.keys(qq, cm, "type", "items", "style")
					c.enum(qq+".type", cm["type"], false, "TableCell")
					c.acElements(qq+".items", cm["items"], texts)
				}
			}
		default:
			c.fail(p, "element %v is not one Logline should send", e["type"])
		}
	}
}

// checkTeams checks a workflow webhook's message holding one Adaptive
// Card 1.5.
func checkTeams(v any) error {
	c := &checker{}
	m := c.obj("message", normalize(v))
	c.keys("message", m, "type", "attachments")
	c.enum("message.type", m["type"], false, "message")
	atts := c.arr("message.attachments", m["attachments"])
	if len(atts) != 1 {
		c.fail("message.attachments", "%d attachments; a workflow posts one card", len(atts))
	}
	for i, a := range atts {
		p := fmt.Sprintf("message.attachments[%d]", i)
		am := c.obj(p, a)
		c.keys(p, am, "contentType", "contentUrl", "content")
		c.enum(p+".contentType", am["contentType"], false, "application/vnd.microsoft.card.adaptive")
		if am["contentUrl"] != nil {
			c.fail(p+".contentUrl", "null for a card sent inline")
		}
		card := c.obj(p+".content", am["content"])
		c.keys(p+".content", card, "$schema", "type", "version", "body", "actions", "msteams", "fallbackText")
		c.enum(p+".content.type", card["type"], false, "AdaptiveCard")
		c.enum(p+".content.version", card["version"], false, "1.5")
		c.enum(p+".content.$schema", card["$schema"], false, "http://adaptivecards.io/schemas/adaptive-card.json")
		var texts []string
		c.acElements(p+".content.body", card["body"], &texts)
		if acts, ok := card["actions"]; ok {
			for j, x := range c.arr(p+".content.actions", acts) {
				q := fmt.Sprintf("%s.content.actions[%d]", p, j)
				am := c.obj(q, x)
				c.keys(q, am, "type", "title", "url", "style")
				c.enum(q+".type", am["type"], false, "Action.OpenUrl")
				c.str(q+".title", am["title"], 1, 0)
				c.str(q+".url", am["url"], 1, 0)
				if s, ok := am["style"]; ok {
					c.enum(q+".style", s, true, "default", "positive", "destructive")
				}
			}
		}
		if ms, ok := card["msteams"]; ok {
			mm := c.obj(p+".content.msteams", ms)
			c.keys(p+".content.msteams", mm, "width", "entities")
			if w, ok := mm["width"]; ok {
				c.enum(p+".content.msteams.width", w, false, "Full")
			}
			if ents, ok := mm["entities"]; ok {
				all := strings.Join(texts, "\n")
				for j, x := range c.arr(p+".content.msteams.entities", ents) {
					q := fmt.Sprintf("%s.content.msteams.entities[%d]", p, j)
					em := c.obj(q, x)
					c.keys(q, em, "type", "text", "mentioned")
					c.enum(q+".type", em["type"], false, "mention")
					t := c.str(q+".text", em["text"], 1, 0)
					if !strings.HasPrefix(t, "<at>") || !strings.Contains(all, t) {
						c.fail(q+".text", "%q must be <at>...</at> and appear in a TextBlock", t)
					}
					mt := c.obj(q+".mentioned", em["mentioned"])
					c.keys(q+".mentioned", mt, "id", "name")
					c.str(q+".mentioned.id", mt["id"], 1, 0)
					c.str(q+".mentioned.name", mt["name"], 1, 0)
				}
			}
		}
	}
	return c.err()
}

// ---- PagerDuty Events API v2 -------------------------------------------------------------

var routingKey = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)

func checkEventsV2(v any) error {
	c := &checker{}
	m := c.obj("event", normalize(v))
	c.keys("event", m, "routing_key", "event_action", "dedup_key", "payload", "images", "links", "client", "client_url")
	if rk, _ := m["routing_key"].(string); !routingKey.MatchString(rk) {
		c.fail("event.routing_key", "not a 32-character integration key")
	}
	c.enum("event.event_action", m["event_action"], false, "trigger", "acknowledge", "resolve")
	if dk, ok := m["dedup_key"]; ok {
		c.str("event.dedup_key", dk, 1, 255)
	} else if m["event_action"] != "trigger" {
		c.fail("event.dedup_key", "an acknowledge or a resolve needs the dedup key")
	}
	if m["event_action"] != "trigger" {
		for _, k := range []string{"payload", "links", "images", "client", "client_url"} {
			if _, ok := m[k]; ok {
				c.fail("event."+k, "not sent with an acknowledge or a resolve")
			}
		}
		return c.err()
	}
	p := c.obj("event.payload", m["payload"])
	c.keys("event.payload", p, "summary", "source", "severity", "timestamp", "component", "group", "class", "custom_details")
	c.str("event.payload.summary", p["summary"], 1, 1024)
	c.str("event.payload.source", p["source"], 1, 255)
	c.enum("event.payload.severity", p["severity"], false, "critical", "error", "warning", "info")
	if ts, ok := p["timestamp"]; ok {
		if _, err := time.Parse(time.RFC3339, c.str("event.payload.timestamp", ts, 1, 0)); err != nil {
			c.fail("event.payload.timestamp", "not ISO 8601: %v", err)
		}
	}
	for _, k := range []string{"component", "group", "class"} {
		if x, ok := p[k]; ok {
			c.str("event.payload."+k, x, 0, 255)
		}
	}
	if cd, ok := p["custom_details"]; ok {
		c.obj("event.payload.custom_details", cd)
	}
	if links, ok := m["links"]; ok {
		for i, x := range c.arr("event.links", links) {
			q := fmt.Sprintf("event.links[%d]", i)
			lm := c.obj(q, x)
			c.keys(q, lm, "href", "text")
			c.str(q+".href", lm["href"], 1, 0)
			if t, ok := lm["text"]; ok {
				c.str(q+".text", t, 0, 0)
			}
		}
	}
	for _, k := range []string{"client", "client_url"} {
		if x, ok := m[k]; ok {
			c.str("event."+k, x, 1, 0)
		}
	}
	return c.err()
}

// ---- the chat webhooks --------------------------------------------------------------------

// checkChat checks a Slack-compatible message as Mattermost and
// Rocket.Chat read it (text and attachments with title, title_link,
// text, color, fields, footer, ts), or text alone for Google Chat.
func checkChat(v any, format string) error {
	c := &checker{}
	m := c.obj("message", normalize(v))
	if format == ChatText {
		c.keys("message", m, "text")
		c.str("message.text", m["text"], 1, 4096)
		return c.err()
	}
	c.keys("message", m, "text", "attachments")
	c.str("message.text", m["text"], 1, 4000)
	for i, x := range c.arr("message.attachments", m["attachments"]) {
		p := fmt.Sprintf("message.attachments[%d]", i)
		a := c.obj(p, x)
		c.keys(p, a, "fallback", "color", "title", "title_link", "text", "fields", "footer", "ts")
		if col, ok := a["color"].(string); !ok || !hexColor.MatchString(col) {
			c.fail(p+".color", "not a colour")
		}
		c.str(p+".title", a["title"], 1, 0)
		if f, ok := a["fields"]; ok {
			for j, y := range c.arr(p+".fields", f) {
				q := fmt.Sprintf("%s.fields[%d]", p, j)
				fm := c.obj(q, y)
				c.keys(q, fm, "title", "value", "short")
				c.str(q+".title", fm["title"], 1, 0)
				c.str(q+".value", fm["value"], 0, 0)
				c.boolean(q+".short", fm["short"])
			}
		}
		if ts, ok := a["ts"]; ok {
			if _, isNum := ts.(float64); !isNum {
				c.fail(p+".ts", "an epoch number")
			}
		}
	}
	return c.err()
}
