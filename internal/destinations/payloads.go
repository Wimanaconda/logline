// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/saved"
)

// The payloads, one builder per product, each written from the
// product's public documentation of its format (docs/NOTIFICATIONS.md
// links them) and checked against that format's limits in the tests:
// Slack's Block Kit, Teams' Adaptive Card 1.5 as a workflow takes it,
// PagerDuty's Events API v2, and the Slack-compatible attachments and
// plain text the chat webhooks take.

type obj = map[string]any

// maxItemsShown is how many inbox items a message lists by name.
const maxItemsShown = 5

func sevWord(s string) string {
	if s == "" {
		return "Medium"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func resultsWord(n int) string {
	if n == 1 {
		return "1 result"
	}
	return fmt.Sprintf("%d results", n)
}

// detail is the run's message when it says more than the count the
// message shows anyway ("12 results").
func (m Message) detail() string {
	if m.Text == resultsWord(m.Count) || m.Text == "" {
		return ""
	}
	return m.Text
}

// people is who did what a notice, a resolve or an acknowledgement is
// about, and their note; a test names its sender in its footer instead.
func (m Message) people() string {
	if m.Kind != KindNotice && m.Kind != KindResolve && m.Kind != KindAck {
		return ""
	}
	return strings.TrimSpace(strings.TrimSpace("By "+m.By) + " " + m.Note)
}

func itemName(r saved.ItemRef) string {
	s := fmt.Sprintf("#%d", r.ID)
	if r.Label != "" {
		s += " " + r.Label
	}
	return s
}

// rowsTable lays rows out as monospaced text, the columns padded, cut
// to fit max bytes.
func rowsTable(cols []string, rows []map[string]any, max int) string {
	if len(cols) == 0 || len(rows) == 0 {
		return ""
	}
	width := make([]int, len(cols))
	cells := make([][]string, len(rows))
	for i, c := range cols {
		width[i] = utf8.RuneCountInString(c)
	}
	for r, row := range rows {
		cells[r] = make([]string, len(cols))
		for i, c := range cols {
			v := cell(row[c])
			if utf8.RuneCountInString(v) > 40 {
				v = clip(v, 40)
			}
			cells[r][i] = v
			width[i] = max0(width[i], utf8.RuneCountInString(v))
		}
	}
	line := func(vals []string) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = v + strings.Repeat(" ", width[i]-utf8.RuneCountInString(v))
		}
		return strings.TrimRight(strings.Join(parts, "  "), " ")
	}
	var b strings.Builder
	b.WriteString(line(cols))
	for _, c := range cells {
		l := "\n" + line(c)
		if b.Len()+len(l) > max {
			b.WriteString("\n…")
			break
		}
		b.WriteString(l)
	}
	return b.String()
}

func max0(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// topText is a field's commonest values in words: web-1 (12), web-2 (3), 4 more.
func topText(f FieldTop) string {
	if len(f.Top) == 0 {
		return "(none)"
	}
	parts := make([]string, len(f.Top))
	for i, v := range f.Top {
		parts[i] = fmt.Sprintf("%s (%d)", v.Value, v.Count)
	}
	s := strings.Join(parts, ", ")
	if f.Distinct > len(f.Top) {
		s += fmt.Sprintf(", %d more", f.Distinct-len(f.Top))
	}
	return s
}

// ---- Slack: Block Kit ---------------------------------------------------------

func mrkdwn(text string) obj { return obj{"type": "mrkdwn", "text": text} }
func plain(text string) obj  { return obj{"type": "plain_text", "text": text, "emoji": false} }

func slackLink(url, text string) string {
	if url == "" {
		return slackEscape(text)
	}
	return "<" + url + "|" + strings.NewReplacer("|", "/", ">", "", "<", "").Replace(slackEscape(text)) + ">"
}

// itemLines are the inbox items as Slack lines.
func slackItems(items []saved.ItemRef) string {
	var lines []string
	for i, r := range items {
		if i == maxItemsShown {
			lines = append(lines, fmt.Sprintf("and %d more", len(items)-maxItemsShown))
			break
		}
		l := slackLink(r.Link, itemName(r))
		if r.New {
			l += " (new)"
		}
		if r.Case > 0 {
			l += " in " + slackLink(r.CaseLink, fmt.Sprintf("case C-%d", r.Case))
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n")
}

// SlackPayload is the message as Slack's chat.postMessage and an
// incoming webhook take it: a line of text (the notification, with the
// mention) and an attachment in the severity's colour holding the
// blocks. A bot's adds its channel and, for a reply, the thread.
func SlackPayload(m Message) obj {
	color := severityColor(m.Severity)
	if m.Kind == KindResolve {
		color = "#16a34a"
	}
	text := slackEscape(m.Summary())
	if mt := SlackMention(m.Mention); mt != "" && m.Kind != KindResolve && m.Kind != KindAck {
		text = mt + " " + text
	}
	var blocks []obj
	switch m.Kind {
	case KindResolve, KindAck, KindNotice:
		line := "*" + slackEscape(m.Headline()) + "*"
		if m.By != "" {
			line += " by " + slackEscape(m.By)
		}
		if m.Note != "" {
			line += "\n>" + slackEscape(clip(m.Note, 1500))
		}
		if len(m.Items) > 0 {
			line += "\n" + slackItems(m.Items)
		}
		blocks = append(blocks, obj{"type": "section", "text": mrkdwn(clip(line, 2900))})
	default:
		blocks = append(blocks, obj{"type": "header", "text": plain(clip(m.Headline(), 150))})
		facts := []obj{mrkdwn("*Severity*\n" + sevWord(m.Severity)), mrkdwn("*Results*\n" + fmt.Sprint(m.Count))}
		if m.Detection != "" {
			facts = append(facts, mrkdwn("*Detection*\n"+slackEscape(clip(m.Detection, 200))))
		} else if m.Alert != "" {
			facts = append(facts, mrkdwn("*Alert*\n"+slackLink(m.Page, m.Alert)))
		}
		if m.Group != "" {
			facts = append(facts, mrkdwn("*For*\n"+slackEscape(clip(m.Group, 300))))
		} else if len(m.Items) == 1 && m.Items[0].Label != "" {
			facts = append(facts, mrkdwn("*Entity*\n"+slackEscape(clip(m.Items[0].Label, 300))))
		}
		if m.Health != "" {
			facts = append(facts, mrkdwn("*Health check*\n"+slackEscape(m.Health)))
		}
		sec := obj{"type": "section", "fields": facts}
		if d := m.detail(); d != "" {
			sec["text"] = mrkdwn(slackEscape(clip(d, 2900)))
		}
		blocks = append(blocks, sec)
		if len(m.Items) > 0 {
			blocks = append(blocks, obj{"type": "section", "text": mrkdwn(clip("*In the alert inbox*\n"+slackItems(m.Items), 2900))})
		}
		if len(m.Fields) > 0 {
			var ff []obj
			for i, f := range m.Fields {
				if i == 10 {
					break
				}
				ff = append(ff, mrkdwn(clip("*"+slackEscape(f.Field)+"*\n"+slackEscape(topText(f)), 1900)))
			}
			blocks = append(blocks, obj{"type": "section", "fields": ff})
		}
		if t := rowsTable(m.Columns, m.Rows, 2800); t != "" {
			head := fmt.Sprintf("*The first %d of %s*", len(m.Rows), resultsWord(m.Count))
			blocks = append(blocks, obj{"type": "section", "text": mrkdwn(head + "\n```" + strings.ReplaceAll(t, "```", "'''") + "```")})
		}
		var btns []obj
		if len(m.Items) > 0 && m.Items[0].Link != "" {
			label := "Open the item"
			if len(m.Items) > 1 {
				label = fmt.Sprintf("Open #%d", m.Items[0].ID)
			}
			btns = append(btns, obj{"type": "button", "text": plain(label), "url": m.Items[0].Link, "action_id": "open-item", "style": "primary"})
		}
		if m.Page != "" {
			btns = append(btns, obj{"type": "button", "text": plain("Open the alert"), "url": m.Page, "action_id": "open-alert"})
		}
		if m.Search != "" && len(m.Search) <= 3000 {
			btns = append(btns, obj{"type": "button", "text": plain("Search"), "url": m.Search, "action_id": "open-search"})
		}
		if len(btns) > 0 {
			blocks = append(blocks, obj{"type": "actions", "elements": btns})
		}
		ctx := "Logline"
		if m.Host != "" {
			ctx += " on " + slackEscape(m.Host)
		}
		ctx += " · " + m.At.UTC().Format("2006-01-02 15:04 UTC")
		if len(m.Attack) > 0 {
			ctx += " · " + slackEscape(clip(strings.Join(m.Attack, " "), 300))
		}
		if m.Kind == KindTest {
			ctx = "A test message: nothing fired. " + ctx
			if m.By != "" {
				ctx += " · sent by " + slackEscape(m.By)
			}
		}
		blocks = append(blocks, obj{"type": "context", "elements": []obj{mrkdwn(clip(ctx, 2900))}})
	}
	return obj{"text": clip(text, 3000), "attachments": []obj{{"color": color, "fallback": clip(m.Summary(), 300), "blocks": blocks}}}
}

// ---- Microsoft Teams: an Adaptive Card through a workflow ---------------------

func teamsStyle(sev string) string {
	switch sev {
	case "critical", "high":
		return "attention"
	case "medium":
		return "warning"
	case "low":
		return "accent"
	}
	return "emphasis"
}

func textBlock(text string, opts obj) obj {
	b := obj{"type": "TextBlock", "text": text, "wrap": true}
	for k, v := range opts {
		b[k] = v
	}
	return b
}

func mdLink(url, text string) string {
	text = strings.NewReplacer("[", "(", "]", ")").Replace(text)
	if url == "" {
		return text
	}
	return "[" + text + "](" + url + ")"
}

// TeamsPayload is the message as a Teams workflow's "When a Teams
// webhook request is received" trigger takes it: a message with one
// Adaptive Card 1.5 attachment, a band in the severity's style at the
// top, the facts, the items, the fields as a fact set, the rows as a
// table, and buttons to open the item and the alert.
func TeamsPayload(m Message) obj {
	style := teamsStyle(m.Severity)
	if m.Kind == KindResolve {
		style = "good"
	}
	eyebrow := strings.ToUpper(sevWord(m.Severity))
	switch m.Kind {
	case KindResolve:
		eyebrow = "RESOLVED"
	case KindAck:
		eyebrow = "ACKNOWLEDGED"
	case KindTest:
		eyebrow = "TEST · " + eyebrow
	case KindNotice:
		eyebrow = "ALERT INBOX"
	}
	color := map[string]string{"attention": "attention", "warning": "warning", "accent": "accent", "good": "good"}[style]
	head := []obj{textBlock(eyebrow, obj{"size": "Small", "weight": "Bolder", "color": orDefault(color)}), textBlock(clip(m.Headline(), 300), obj{"size": "Large", "weight": "Bolder"})}
	body := []obj{{"type": "Container", "style": style, "bleed": true, "items": head}}
	mentionText, people := TeamsMentions(m.Mention)
	if m.Kind == KindResolve || m.Kind == KindAck {
		mentionText, people = "", nil
	}
	if mentionText != "" {
		body = append(body, textBlock(mentionText, nil))
	}
	if m.Kind == KindResolve || m.Kind == KindAck || m.Kind == KindNotice {
		line := ""
		if m.By != "" {
			line = "By " + m.By
		}
		if m.Note != "" {
			if line != "" {
				line += ": "
			}
			line += clip(m.Note, 1500)
		}
		if line != "" {
			body = append(body, textBlock(line, nil))
		}
	} else if d := m.detail(); d != "" {
		body = append(body, textBlock(clip(d, 2000), nil))
	}
	if m.Kind != KindNotice && m.Kind != KindResolve && m.Kind != KindAck {
		facts := []obj{{"title": "Severity", "value": sevWord(m.Severity)}, {"title": "Results", "value": fmt.Sprint(m.Count)}}
		if m.Detection != "" {
			facts = append(facts, obj{"title": "Detection", "value": m.Detection})
		} else if m.Alert != "" {
			facts = append(facts, obj{"title": "Alert", "value": m.Alert})
		}
		if m.Group != "" {
			facts = append(facts, obj{"title": "For", "value": clip(m.Group, 300)})
		} else if len(m.Items) == 1 && m.Items[0].Label != "" {
			facts = append(facts, obj{"title": "Entity", "value": clip(m.Items[0].Label, 300)})
		}
		if m.Health != "" {
			facts = append(facts, obj{"title": "Health check", "value": m.Health})
		}
		facts = append(facts, obj{"title": "Fired", "value": m.At.UTC().Format("2006-01-02 15:04 UTC")})
		body = append(body, obj{"type": "FactSet", "facts": facts, "spacing": "Medium"})
	}
	if len(m.Items) > 0 {
		var lines []string
		for i, r := range m.Items {
			if i == maxItemsShown {
				lines = append(lines, fmt.Sprintf("and %d more", len(m.Items)-maxItemsShown))
				break
			}
			l := mdLink(r.Link, itemName(r))
			if r.New {
				l += " (new)"
			}
			if r.Case > 0 {
				l += " in " + mdLink(r.CaseLink, fmt.Sprintf("case C-%d", r.Case))
			}
			lines = append(lines, "- "+l)
		}
		body = append(body, textBlock("**In the alert inbox**", obj{"spacing": "Medium"}), textBlock(strings.Join(lines, "\r"), obj{"spacing": "Small"}))
	}
	if len(m.Fields) > 0 {
		var facts []obj
		for _, f := range m.Fields {
			facts = append(facts, obj{"title": f.Field, "value": clip(topText(f), 500)})
		}
		body = append(body, textBlock("**Top values**", obj{"spacing": "Medium"}), obj{"type": "FactSet", "facts": facts})
	}
	if len(m.Rows) > 0 && len(m.Columns) > 0 {
		cols := make([]obj, len(m.Columns))
		for i := range cols {
			cols[i] = obj{"width": 1}
		}
		hdr := make([]obj, len(m.Columns))
		for i, c := range m.Columns {
			hdr[i] = obj{"type": "TableCell", "items": []obj{textBlock(c, obj{"weight": "Bolder"})}}
		}
		rows := []obj{{"type": "TableRow", "cells": hdr}}
		for _, r := range m.Rows {
			cells := make([]obj, len(m.Columns))
			for i, c := range m.Columns {
				cells[i] = obj{"type": "TableCell", "items": []obj{textBlock(cell(r[c]), obj{"fontType": "Monospace", "size": "Small"})}}
			}
			rows = append(rows, obj{"type": "TableRow", "cells": cells})
		}
		body = append(body, textBlock(fmt.Sprintf("**The first %d of %s**", len(m.Rows), resultsWord(m.Count)), obj{"spacing": "Medium"}),
			obj{"type": "Table", "columns": cols, "rows": rows, "firstRowAsHeader": true, "showGridLines": true, "gridStyle": "default"})
	}
	foot := "Logline"
	if m.Host != "" {
		foot += " on " + m.Host
	}
	if len(m.Attack) > 0 {
		foot += " · " + clip(strings.Join(m.Attack, " "), 300)
	}
	if m.Kind == KindTest {
		foot = "A test message: nothing fired. " + foot
		if m.By != "" {
			foot += " · sent by " + m.By
		}
	}
	body = append(body, textBlock(foot, obj{"size": "Small", "isSubtle": true, "spacing": "Medium"}))
	var actions []obj
	if len(m.Items) > 0 && m.Items[0].Link != "" {
		label := "Open the item"
		if len(m.Items) > 1 {
			label = fmt.Sprintf("Open #%d", m.Items[0].ID)
		}
		actions = append(actions, obj{"type": "Action.OpenUrl", "title": label, "url": m.Items[0].Link, "style": "positive"})
	}
	if m.Page != "" {
		actions = append(actions, obj{"type": "Action.OpenUrl", "title": "Open the alert", "url": m.Page})
	}
	if m.Search != "" {
		actions = append(actions, obj{"type": "Action.OpenUrl", "title": "Search", "url": m.Search})
	}
	card := obj{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.5", "body": body,
		"fallbackText": clip(m.Summary(), 300)}
	if len(actions) > 0 {
		card["actions"] = actions
	}
	ms := obj{"width": "Full"}
	if len(people) > 0 {
		var ents []obj
		for _, p := range people {
			ents = append(ents, obj{"type": "mention", "text": "<at>" + p + "</at>", "mentioned": obj{"id": p, "name": p}})
		}
		ms["entities"] = ents
	}
	card["msteams"] = ms
	return obj{"type": "message", "attachments": []obj{{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}}
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

// ---- PagerDuty: Events API v2 -----------------------------------------------------

// pdSeverity maps Logline's five severities on PagerDuty's four.
func pdSeverity(sev string) string {
	switch sev {
	case "critical":
		return "critical"
	case "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "info"
}

// PagerDutyEvent is a trigger for a firing (one per inbox item, with
// that item's dedup key), or an acknowledge or a resolve of key.
func PagerDutyEvent(d Destination, m Message, action, key string) obj {
	ev := obj{"routing_key": d.RoutingKey, "event_action": action, "dedup_key": key}
	if action != "trigger" {
		return ev
	}
	source := "logline"
	if m.Host != "" {
		source = "logline on " + m.Host
	}
	details := obj{"message": m.Text, "results": m.Count}
	if m.Description != "" {
		details["description"] = clip(m.Description, 1000)
	}
	if m.Query != "" {
		details["search"] = clip(m.Query, 2000)
	}
	if m.Health != "" {
		details["health_check"] = m.Health
	}
	if m.Group != "" {
		details["for"] = m.Group
	}
	if len(m.Items) > 0 {
		var items []obj
		for _, r := range m.Items {
			it := obj{"id": r.ID}
			if r.Label != "" {
				it["entity"] = r.Label
			}
			if r.Case > 0 {
				it["case"] = fmt.Sprintf("C-%d", r.Case)
			}
			items = append(items, it)
		}
		details["inbox_items"] = items
	}
	if len(m.Attack) > 0 {
		details["attack"] = m.Attack
	}
	for _, f := range m.Fields {
		details["top_"+f.Field] = topText(f)
	}
	if len(m.Rows) > 0 {
		var rows []obj
		for _, r := range m.Rows {
			row := obj{}
			for _, c := range m.Columns {
				row[c] = cell(r[c])
			}
			rows = append(rows, row)
		}
		details["rows"] = rows
	}
	if m.Kind == KindTest {
		details["test"] = "A test from Logline: nothing fired."
	}
	class := "alert"
	switch {
	case m.Detection != "":
		class = "detection"
	case m.Health != "":
		class = "health"
	}
	pl := obj{"summary": clip(m.Summary(), 1024), "source": clip(source, 255), "severity": pdSeverity(m.Severity), "timestamp": m.At.UTC().Format(time.RFC3339),
		"component": clip(m.Alert, 255), "group": clip(m.Title, 255), "class": class, "custom_details": details}
	ev["payload"] = pl
	var links []obj
	for i, r := range m.Items {
		if i == maxItemsShown || r.Link == "" {
			break
		}
		links = append(links, obj{"href": r.Link, "text": "Inbox item " + itemName(r)})
		if r.CaseLink != "" {
			links = append(links, obj{"href": r.CaseLink, "text": fmt.Sprintf("Case C-%d", r.Case)})
		}
	}
	if m.Page != "" {
		links = append(links, obj{"href": m.Page, "text": "The alert in Logline"})
	}
	if len(links) > 0 {
		ev["links"] = links
	}
	ev["client"] = "Logline"
	if m.Page != "" {
		ev["client_url"] = m.Page
	}
	return ev
}

// ---- a chat webhook -------------------------------------------------------------------

// ChatPayload is the message for a chat webhook: Slack-compatible
// attachments (Mattermost and Rocket.Chat read them) or text alone
// (Google Chat refuses any other field).
func ChatPayload(d Destination, m Message) obj {
	if d.Format == ChatText {
		return obj{"text": chatText(m)}
	}
	text := m.Summary()
	if m.Mention != "" && m.Kind != KindResolve && m.Kind != KindAck {
		text = m.Mention + " " + text
	}
	color := severityColor(m.Severity)
	if m.Kind == KindResolve {
		color = "#16a34a"
	}
	link := m.Page
	if len(m.Items) > 0 && m.Items[0].Link != "" {
		link = m.Items[0].Link
	}
	att := obj{"fallback": clip(m.Summary(), 300), "color": color, "title": clip(m.Headline(), 250), "ts": m.At.Unix()}
	if link != "" {
		att["title_link"] = link
	}
	var body []string
	if d := m.detail(); d != "" {
		body = append(body, d)
	}
	if p := m.people(); p != "" {
		body = append(body, p)
	}
	for i, r := range m.Items {
		if i == maxItemsShown {
			body = append(body, fmt.Sprintf("and %d more", len(m.Items)-maxItemsShown))
			break
		}
		l := "[" + itemName(r) + "](" + r.Link + ")"
		if r.Link == "" {
			l = itemName(r)
		}
		if r.Case > 0 {
			l += fmt.Sprintf(" in case C-%d", r.Case)
		}
		body = append(body, l)
	}
	if t := rowsTable(m.Columns, m.Rows, 3000); t != "" {
		body = append(body, "```\n"+t+"\n```")
	}
	att["text"] = clip(strings.Join(body, "\n"), 6000)
	fields := []obj{{"title": "Severity", "value": sevWord(m.Severity), "short": true}, {"title": "Results", "value": fmt.Sprint(m.Count), "short": true}}
	if m.Group != "" {
		fields = append(fields, obj{"title": "For", "value": m.Group, "short": false})
	}
	for _, f := range m.Fields {
		fields = append(fields, obj{"title": f.Field, "value": topText(f), "short": true})
	}
	if m.Kind != KindNotice && m.Kind != KindResolve && m.Kind != KindAck {
		att["fields"] = fields
	}
	foot := "Logline"
	if m.Host != "" {
		foot += " on " + m.Host
	}
	if m.Kind == KindTest {
		foot = "A test message: nothing fired. " + foot
		if m.By != "" {
			foot += " · sent by " + m.By
		}
	}
	att["footer"] = foot
	return obj{"text": clip(text, 4000), "attachments": []obj{att}}
}

// chatText is the message as text with the light formatting Google
// Chat and most chat webhooks read: *bold*, `code` and <url|text> links.
func chatText(m Message) string {
	var b strings.Builder
	if m.Mention != "" && m.Kind != KindResolve && m.Kind != KindAck {
		b.WriteString(m.Mention + " ")
	}
	fmt.Fprintf(&b, "*%s* · %s", m.Headline(), sevWord(m.Severity))
	if m.Kind != KindNotice && m.Kind != KindResolve && m.Kind != KindAck {
		fmt.Fprintf(&b, " · %s", resultsWord(m.Count))
	}
	if d := m.detail(); d != "" {
		b.WriteString("\n" + d)
	}
	if p := m.people(); p != "" {
		b.WriteString("\n" + p)
	}
	if m.Group != "" {
		b.WriteString("\nFor " + m.Group)
	}
	for i, r := range m.Items {
		if i == maxItemsShown {
			fmt.Fprintf(&b, "\nand %d more", len(m.Items)-maxItemsShown)
			break
		}
		if r.Link != "" {
			fmt.Fprintf(&b, "\n<%s|%s>", r.Link, itemName(r))
		} else {
			b.WriteString("\n" + itemName(r))
		}
		if r.Case > 0 {
			fmt.Fprintf(&b, " in case C-%d", r.Case)
		}
	}
	for _, f := range m.Fields {
		fmt.Fprintf(&b, "\n%s: %s", f.Field, topText(f))
	}
	if t := rowsTable(m.Columns, m.Rows, 3000); t != "" {
		b.WriteString("\n```\n" + t + "\n```")
	}
	if m.Page != "" {
		fmt.Fprintf(&b, "\n<%s|Open the alert>", m.Page)
	}
	if m.Kind == KindTest {
		b.WriteString("\n_A test message from Logline")
		if m.By != "" {
			b.WriteString(", sent by " + m.By)
		}
		b.WriteString(": nothing fired._")
	}
	return clip(b.String(), 4000)
}

// Payload is the JSON a destination is sent for a message, as the
// preview shows it; a PagerDuty trigger's dedup key is key.
func Payload(d Destination, m Message, key string) obj {
	switch d.Type {
	case TypeSlack:
		p := SlackPayload(m)
		if d.Mode == SlackBot {
			p["channel"] = d.Channel
			p["unfurl_links"] = false
		}
		return p
	case TypeTeams:
		return TeamsPayload(m)
	case TypePagerDuty:
		action := "trigger"
		switch m.Kind {
		case KindResolve:
			action = "resolve"
		case KindAck:
			action = "acknowledge"
		}
		return PagerDutyEvent(d, m, action, key)
	}
	return ChatPayload(d, m)
}
