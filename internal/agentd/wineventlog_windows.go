// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Wimanaconda/logline/internal/agent"
)

// The event log API (wevtapi.dll), called directly.
var (
	wevtapi                      = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe             = wevtapi.NewProc("EvtSubscribe")
	procEvtQuery                 = wevtapi.NewProc("EvtQuery")
	procEvtNext                  = wevtapi.NewProc("EvtNext")
	procEvtRender                = wevtapi.NewProc("EvtRender")
	procEvtClose                 = wevtapi.NewProc("EvtClose")
	procEvtCreateBookmark        = wevtapi.NewProc("EvtCreateBookmark")
	procEvtFormatMessage         = wevtapi.NewProc("EvtFormatMessage")
	procEvtOpenPublisherMetadata = wevtapi.NewProc("EvtOpenPublisherMetadata")
)

const (
	evtSubscribeToFutureEvents      = 1
	evtSubscribeStartAtOldestRecord = 2
	evtSubscribeStartAfterBookmark  = 3
	evtQueryChannelPath             = 0x1
	evtQueryReverseDirection        = 0x200
	evtRenderEventXML               = 1
	evtFormatMessageEvent           = 1

	errNoMoreItems         = syscall.Errno(259)
	errInsufficientBuffer  = syscall.Errno(122)
	errInvalidOperation    = syscall.Errno(4317)
	errEvtChannelNotFound  = syscall.Errno(15007)
	errEvtQueryResultStale = syscall.Errno(15011)
	errAccessDenied        = syscall.Errno(5)

	evtBatch       = 64
	channelRetry   = 5 * time.Minute
	publisherCache = 256
)

func init() {
	newWinEventLogInput = func(spec agent.Input, e *env) (inputRunner, error) {
		if err := wevtapi.Load(); err != nil {
			return nil, fmt.Errorf("the event log API is not on this host: %w", err)
		}
		in := &winEventInput{spec: spec, env: e, channels: map[string]*evtChannel{}, publishers: map[string]windows.Handle{}}
		in.state.Store("starting")
		in.note.Store("")
		in.problems.Store("")
		return in, nil
	}
}

// evtChannel is one channel's subscription.
type evtChannel struct {
	name   string
	sub    windows.Handle
	signal windows.Handle
	err    string
	retry  time.Time
}

// winEventInput reads Windows event log channels, from the bookmark the
// engine last acknowledged.
type winEventInput struct {
	spec agent.Input
	env  *env

	mu         sync.Mutex
	channels   map[string]*evtChannel
	publishers map[string]windows.Handle

	// problems are the channels not read and why; note the last event
	// given up on.
	state, note, problems  atomic.Value
	events, bytes, dropped atomic.Int64
	lastSkipLog            atomic.Int64 // unix seconds
}

// skip counts an event given up on, keeps why for the page and logs it,
// at most once a minute.
func (in *winEventInput) skip(why string) {
	in.dropped.Add(1)
	in.note.Store(why)
	now := time.Now().Unix()
	if last := in.lastSkipLog.Load(); now-last >= 60 && in.lastSkipLog.CompareAndSwap(last, now) {
		in.env.log.Warn("event log event skipped", "input", in.spec.ID, "why", why)
	}
}

// evtCall calls an event log function. Callers pass buffers and out
// values as uintptr(unsafe.Pointer(...)); uintptrescapes moves what they
// point at to the heap and keeps it alive for the call, as it does for
// LazyProc.Call. Without it a buffer on the goroutine's stack can move
// when the stack grows, and the API writes into the old copy: an event
// then renders as nothing.
//
//go:uintptrescapes
func evtCall(p *windows.LazyProc, args ...uintptr) (uintptr, error) {
	r, _, err := p.Call(args...)
	if r == 0 {
		if errno, ok := err.(syscall.Errno); ok && errno != 0 {
			return 0, errno
		}
		return 0, errors.New(p.Name + " failed")
	}
	return r, nil
}

func evtClose(h windows.Handle) {
	if h != 0 {
		procEvtClose.Call(uintptr(h)) // best effort: closing a handle
	}
}

// bookmarkXML is the bookmark for a record of a channel, as the event log
// writes one; the agent keeps the record number and builds this when it
// starts, so only an acknowledged event moves the position.
func bookmarkXML(channel string, record uint64) string {
	var b strings.Builder
	b.WriteString("<BookmarkList><Bookmark Channel='")
	xml.EscapeText(&b, []byte(channel))
	fmt.Fprintf(&b, "' RecordId='%d' IsCurrent='true'/></BookmarkList>", record)
	return b.String()
}

// latestRecord is the newest record number of a channel (0 when empty).
func latestRecord(channel, query string) (uint64, error) {
	ch, _ := windows.UTF16PtrFromString(channel) // cannot fail: channel names are checked for NULs
	q, _ := windows.UTF16PtrFromString(query)    // cannot fail: likewise
	h, err := evtCall(procEvtQuery, 0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer evtClose(windows.Handle(h))
	var ev windows.Handle
	var got uint32
	if _, err := evtCall(procEvtNext, h, 1, uintptr(unsafe.Pointer(&ev)), 1000, 0, uintptr(unsafe.Pointer(&got))); err != nil {
		if errors.Is(err, errNoMoreItems) {
			return 0, nil
		}
		return 0, err
	}
	defer evtClose(ev)
	x, err := renderXML(ev)
	if err != nil {
		return 0, err
	}
	var w winEventXML
	if err := xml.Unmarshal([]byte(x), &w); err != nil {
		return 0, err
	}
	return w.System.EventRecordID, nil
}

// subscribe opens a channel's subscription after the acknowledged record,
// or from where the configuration says on a first start.
func (in *winEventInput) subscribe(c *evtChannel) error {
	query := in.spec.Query
	if query == "" {
		query = "*"
	}
	var rec uint64
	known := in.env.state.Position(in.spec.ID, c.name, &rec)
	flags := uintptr(evtSubscribeToFutureEvents)
	var bookmark uintptr
	switch {
	case known && rec > 0:
		flags = evtSubscribeStartAfterBookmark
	case in.spec.StartAt == "beginning":
		flags = evtSubscribeStartAtOldestRecord
	default:
		latest, err := latestRecord(c.name, query)
		if err != nil {
			return err
		}
		if latest > 0 {
			rec = latest
			in.env.state.SetPosition(in.spec.ID, c.name, rec)
			flags = evtSubscribeStartAfterBookmark
		}
	}
	if flags == evtSubscribeStartAfterBookmark {
		bx, _ := windows.UTF16PtrFromString(bookmarkXML(c.name, rec)) // cannot fail: no NULs in it
		h, err := evtCall(procEvtCreateBookmark, uintptr(unsafe.Pointer(bx)))
		if err != nil {
			return fmt.Errorf("bookmark: %w", err)
		}
		bookmark = h
		defer evtClose(windows.Handle(h))
	}
	sig, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return err
	}
	ch, _ := windows.UTF16PtrFromString(c.name) // cannot fail: checked
	q, _ := windows.UTF16PtrFromString(query)   // cannot fail: checked
	h, err := evtCall(procEvtSubscribe, 0, uintptr(sig), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), bookmark, 0, 0, flags)
	if err != nil {
		windows.CloseHandle(sig)
		return err
	}
	c.sub, c.signal = windows.Handle(h), sig
	return nil
}

func channelProblem(err error) string {
	switch {
	case errors.Is(err, errEvtChannelNotFound):
		return "no such channel on this host"
	case errors.Is(err, errAccessDenied):
		return "access denied: the agent's account needs to be in Event Log Readers (the installer does this), or run as LocalSystem"
	}
	return err.Error()
}

// Run reads every channel until ctx ends.
func (in *winEventInput) Run(ctx context.Context) error {
	for _, name := range in.spec.Channels {
		in.channels[name] = &evtChannel{name: name}
	}
	defer in.closeAll()
	for {
		in.openDue()
		var waits []windows.Handle
		var chans []*evtChannel
		in.mu.Lock()
		for _, c := range in.channels {
			if c.sub != 0 {
				waits = append(waits, c.signal)
				chans = append(chans, c)
			}
		}
		in.mu.Unlock()
		if len(waits) == 0 {
			in.state.Store("failed")
			if !sleepCtx(ctx, 30*time.Second) {
				return nil
			}
			continue
		}
		in.state.Store("waiting")
		r, err := windows.WaitForMultipleObjects(waits, false, 1000)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("waiting on the channels: %w", err)
		}
		if r == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		// Read every channel that has something, not only the one that
		// woke the wait, so a busy channel cannot starve the others.
		for _, c := range chans {
			if err := in.drain(ctx, c); err != nil {
				return err
			}
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// openDue subscribes the channels that are not, when their retry is due.
func (in *winEventInput) openDue() {
	in.mu.Lock()
	defer in.mu.Unlock()
	var problems []string
	for _, c := range in.channels {
		if c.sub == 0 && time.Now().After(c.retry) {
			if err := in.subscribe(c); err != nil {
				c.err, c.retry = channelProblem(err), time.Now().Add(channelRetry)
				in.env.log.Warn("event log channel not read; retrying in five minutes", "input", in.spec.ID, "channel", c.name, "err", c.err)
			} else {
				c.err = ""
			}
		}
		if c.err != "" {
			problems = append(problems, c.name+": "+c.err)
		}
	}
	sort.Strings(problems)
	in.problems.Store(strings.Join(problems, "; "))
}

// drain reads what a channel has, in batches.
func (in *winEventInput) drain(ctx context.Context, c *evtChannel) error {
	handles := make([]windows.Handle, evtBatch)
	for {
		var got uint32
		_, err := evtCall(procEvtNext, uintptr(c.sub), evtBatch, uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&got)))
		if err != nil {
			if errors.Is(err, errNoMoreItems) || errors.Is(err, errInvalidOperation) {
				windows.ResetEvent(c.signal) // best effort: the next wait checks again
				return nil
			}
			if errors.Is(err, errEvtQueryResultStale) {
				// The log was cleared or overwrote what the bookmark
				// pointed at: open it again from the bookmark.
				in.reopen(c, "the channel's log moved past the bookmark (cleared or full); some events may be missing")
				return nil
			}
			in.reopen(c, "reading: "+err.Error())
			return nil
		}
		in.state.Store("reading")
		for i := 0; i < int(got); i++ {
			h := handles[i]
			err := in.event(ctx, c, h)
			evtClose(h)
			if err != nil {
				for _, rest := range handles[i+1 : got] {
					evtClose(rest)
				}
				return err
			}
		}
		if err := in.env.gov.Pace(ctx); err != nil {
			return err
		}
	}
}

func (in *winEventInput) reopen(c *evtChannel, why string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.dropped.Add(1)
	in.env.log.Warn("event log channel reopened", "input", in.spec.ID, "channel", c.name, "why", why)
	evtClose(c.sub)
	windows.CloseHandle(c.signal)
	c.sub, c.signal, c.retry = 0, 0, time.Now().Add(5*time.Second)
}

// renderXML is an event as its XML.
func renderXML(h windows.Handle) (string, error) {
	buf := make([]uint16, 4096)
	for {
		var used, props uint32
		_, err := evtCall(procEvtRender, 0, uintptr(h), evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if err == nil {
			return windows.UTF16ToString(buf[:used/2]), nil
		}
		if errors.Is(err, errInsufficientBuffer) && used/2 > uint32(len(buf)) && used < 16<<20 {
			buf = make([]uint16, used/2+1)
			continue
		}
		return "", err
	}
}

// message renders an event's message with its provider's strings; "" when
// the provider has none on this host.
func (in *winEventInput) message(h windows.Handle, provider string) string {
	in.mu.Lock()
	pm, ok := in.publishers[provider]
	if !ok {
		if len(in.publishers) >= publisherCache {
			for k, v := range in.publishers {
				evtClose(v)
				delete(in.publishers, k)
				break
			}
		}
		p, _ := windows.UTF16PtrFromString(provider) // cannot fail: from XML, no NULs
		r, err := evtCall(procEvtOpenPublisherMetadata, 0, uintptr(unsafe.Pointer(p)), 0, 0, 0)
		if err != nil {
			r = 0
		}
		pm = windows.Handle(r)
		in.publishers[provider] = pm
	}
	in.mu.Unlock()
	if pm == 0 {
		return ""
	}
	buf := make([]uint16, 2048)
	for {
		var used uint32
		_, err := evtCall(procEvtFormatMessage, uintptr(pm), uintptr(h), 0, 0, 0, evtFormatMessageEvent, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)))
		if err == nil {
			return strings.TrimSpace(windows.UTF16ToString(buf[:used]))
		}
		if errors.Is(err, errInsufficientBuffer) && used > uint32(len(buf)) && used < 1<<20 {
			buf = make([]uint16, used)
			continue
		}
		return ""
	}
}

// winEventXML is what the agent reads of an event's XML.
type winEventXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
			GUID string `xml:"Guid,attr"`
		} `xml:"Provider"`
		EventID     uint32 `xml:"EventID"`
		Version     int    `xml:"Version"`
		Level       int    `xml:"Level"`
		Task        int    `xml:"Task"`
		Opcode      int    `xml:"Opcode"`
		Keywords    string `xml:"Keywords"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Execution     struct {
			ProcessID uint32 `xml:"ProcessID,attr"`
			ThreadID  uint32 `xml:"ThreadID,attr"`
		} `xml:"Execution"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"UserData"`
}

// The keyword bits for the Security log's audit results.
const (
	keywordAuditFailure = 0x10000000000000
	keywordAuditSuccess = 0x20000000000000
)

var fieldNameRe = regexp.MustCompile(`[^A-Za-z0-9_]`)

// event turns one event into the flat JSON the library's
// windows:event:json sourcetype reads (docs/AGENT.md, "Windows event
// logs"), and emits it.
func (in *winEventInput) event(ctx context.Context, c *evtChannel, h windows.Handle) error {
	x, err := renderXML(h)
	if err != nil {
		in.skip(fmt.Sprintf("an event of %s that does not render was skipped: %v", c.name, err))
		return nil
	}
	var w winEventXML
	if err := xml.Unmarshal([]byte(x), &w); err != nil {
		in.skip(fmt.Sprintf("an event of %s whose XML does not read was skipped: %v", c.name, err))
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, w.System.TimeCreated.SystemTime)
	if err != nil {
		t = time.Now()
	}
	t = t.UTC()
	obj := map[string]any{
		"EventTime": t.Format("2006-01-02 15:04:05"),
		// Computer, not the collectors' Hostname: the library entry takes
		// Hostname as the event's host, and an agent's events carry the
		// agent's name, which the page can change.
		"Computer":     w.System.Computer,
		"EventID":      w.System.EventID,
		"SourceName":   w.System.Provider.Name,
		"Channel":      w.System.Channel,
		"RecordNumber": w.System.EventRecordID,
		"Task":         w.System.Task,
		"Opcode":       w.System.Opcode,
		"Severity":     levelName(w.System.Level),
		"EventType":    eventType(w.System.Level, w.System.Keywords),
		"ProcessID":    w.System.Execution.ProcessID,
		"ThreadID":     w.System.Execution.ThreadID,
	}
	if w.System.Provider.GUID != "" {
		obj["ProviderGuid"] = w.System.Provider.GUID
	}
	if w.System.Security.UserID != "" {
		obj["UserID"] = w.System.Security.UserID
	}
	if w.System.Keywords != "" {
		obj["Keywords"] = w.System.Keywords
	}
	n := 0
	for i, d := range w.EventData.Data {
		name := fieldNameRe.ReplaceAllString(d.Name, "_")
		if name == "" {
			name = "Data" + strconv.Itoa(i+1)
		}
		if _, clash := obj[name]; clash {
			name = "EventData_" + name
		}
		if n >= 128 {
			break
		}
		obj[name] = strings.TrimSpace(d.Value)
		n++
	}
	if len(w.UserData.Inner) > 0 && len(w.UserData.Inner) < 32<<10 {
		obj["UserData"] = strings.TrimSpace(string(w.UserData.Inner))
	}
	if in.spec.RenderMessage {
		if m := in.message(h, w.System.Provider.Name); m != "" {
			obj["Message"] = m
		}
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		in.skip(fmt.Sprintf("event %d of %s does not encode: %v", w.System.EventRecordID, c.name, err))
		return nil
	}
	ev := agent.Event{Time: float64(t.UnixMilli()) / 1000, Raw: string(raw), Input: in.spec.ID, Sourcetype: in.spec.Sourcetype, Index: in.spec.Index, Source: in.spec.Source}
	if ev.Sourcetype == "" {
		ev.Sourcetype = "windows:event:json"
	}
	if ev.Source == "" {
		ev.Source = "eventlog:" + c.name
	}
	if len(ev.Raw) > agent.MaxEventBytes {
		in.skip(fmt.Sprintf("event %d of %s is over %d bytes and was skipped", w.System.EventRecordID, c.name, agent.MaxEventBytes))
		return nil
	}
	if err := in.env.pipe.Emit(ctx, item{ev: ev, c: in, source: c.name, pos: w.System.EventRecordID}); err != nil {
		return err
	}
	in.events.Add(1)
	in.bytes.Add(int64(len(ev.Raw)))
	return nil
}

func levelName(l int) string {
	switch l {
	case 1:
		return "CRITICAL"
	case 2:
		return "ERROR"
	case 3:
		return "WARNING"
	case 5:
		return "VERBOSE"
	}
	return "INFO"
}

func eventType(level int, keywords string) string {
	if k, err := strconv.ParseUint(strings.TrimPrefix(keywords, "0x"), 16, 64); err == nil {
		switch {
		case k&keywordAuditFailure != 0:
			return "AUDIT_FAILURE"
		case k&keywordAuditSuccess != 0:
			return "AUDIT_SUCCESS"
		}
	}
	return levelName(level)
}

// Commit records a channel's acknowledged record number.
func (in *winEventInput) Commit(source string, pos any) {
	if rec, ok := pos.(uint64); ok && rec > 0 {
		in.env.state.SetPosition(in.spec.ID, source, rec)
	}
}

func (in *winEventInput) closeAll() {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, c := range in.channels {
		evtClose(c.sub)
		if c.signal != 0 {
			windows.CloseHandle(c.signal)
		}
		c.sub, c.signal = 0, 0
	}
	for k, v := range in.publishers {
		evtClose(v)
		delete(in.publishers, k)
	}
}

// Status is the input's state.
func (in *winEventInput) Status() agent.InputStatus {
	in.mu.Lock()
	open := 0
	for _, c := range in.channels {
		if c.sub != 0 {
			open++
		}
	}
	in.mu.Unlock()
	st, _ := in.state.Load().(string)
	note, _ := in.note.Load().(string)
	if p, _ := in.problems.Load().(string); p != "" {
		note = strings.TrimSuffix(p+"; "+note, "; ")
	}
	return agent.InputStatus{ID: in.spec.ID, Type: in.spec.Type, State: st, Sources: open, Events: in.events.Load(), Bytes: in.bytes.Load(), Dropped: in.dropped.Load(), Note: note}
}
