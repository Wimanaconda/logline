/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The search editor (docs/SEARCH.md, "The editor"): a highlight layer
   behind a query textarea that colours what the engine knows, the live
   parse that underlines the stage the parser refuses, and completion of
   commands, options, fields and functions. The textarea stays the form
   control, so every caller keeps reading .value; the layer is a <pre>
   under it with the same metrics, the textarea's own text transparent.
   The vocabulary (commands, options, keywords, functions) is the
   engine's, from GET /api/spl/vocabulary, fetched once per page. Loaded
   before app.js; app.js, dashboards.js and saved.js call attach() on
   their query boxes and window.Logline.api carries the requests. */
(function () {
  "use strict";

  // app.js hands over its helpers when it has run; attach() is called
  // while it still runs, so every request waits a tick for them.
  const api = (path, opts) => Promise.resolve().then(() => window.Logline.api(path, opts));
  const editors = new Set();

  // ---- the vocabulary -------------------------------------------------------
  let vocab = null, vocabPromise = null;
  function loadVocab() {
    if (vocab) return Promise.resolve(vocab);
    if (vocabPromise) return vocabPromise;
    vocabPromise = api("/api/spl/vocabulary", { noAuthRedirect: true }).then(({ ok, body }) => {
      vocabPromise = null;
      if (!ok) return null;
      const sorted = (xs) => (xs || []).slice().sort();
      vocab = {
        commands: new Set(body.commands || []), options: body.options || {}, keywords: new Set(body.keywords || []),
        functions: new Set(body.functions || []), aggregations: new Set(body.aggregations || []),
        percentiles: body.percentiles ? new RegExp(body.percentiles) : null,
        lists: { commands: sorted(body.commands), functions: sorted(body.functions), aggregations: sorted(body.aggregations) },
      };
      for (const ed of editors) { if (ed.ta.isConnected) ed.render(); else editors.delete(ed); }
      return vocab;
    }, () => { vocabPromise = null; return null; });
    return vocabPromise;
  }

  // ---- scanning -------------------------------------------------------------
  // scan splits a query into tokens with the stage each belongs to,
  // following the parser's lexer: search mode (words run to a space or
  // one of | ( ) [ ] , " = < >) in most stages, eval mode (identifiers,
  // numbers, operators, 'quoted fields') after eval and where. A stage
  // runs from a pipe to the next at the same depth; a [subsearch] opens
  // a nested one that starts with search terms, except after appendpipe,
  // whose bracket starts with a command. Tokens carry the class the
  // layer paints them with; a word in command position that is not a
  // command gets none, so a command turns on as it is completed.
  const EVAL_CMDS = new Set(["eval", "where"]);
  const AGG_CMDS = new Set(["stats", "eventstats", "streamstats", "timechart", "chart"]);
  const SEARCH_OPTS = ["earliest", "latest", "_index_earliest", "_index_latest"];
  const isSpace = (c) => c === " " || c === "\t" || c === "\n" || c === "\r";
  const isDigit = (c) => c >= "0" && c <= "9";
  const isIdentStart = (c) => c === "_" || (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c > "\x7f";
  const isIdent = (c) => isIdentStart(c) || isDigit(c);
  function isWordChar(src, i) {
    const c = src[i];
    if (isSpace(c)) return false;
    switch (c) {
      case "|": case "(": case ")": case "[": case "]": case ",": case "\"": case "=": case "<": case ">": case "`": return false;
      case "!": return src[i + 1] !== "=";
    }
    return true;
  }
  const EVAL_OPS = ["==", "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", "."];
  const SEARCH_OPS = ["!=", "<=", ">=", "=", "<", ">"];
  const CMP_RE = /^(==|!=|<=|>=|=|<|>)/;

  function scan(src) {
    const toks = [], stages = [];
    const n = src.length;
    const stack = [];
    let depth = 0;
    // A stage: where it starts and ends, its command, whether the next
    // word names the command, whether the first word may be `search`.
    const newStage = (start, kind) => {
      const s = { start, end: n, depth, cmd: kind === "search" ? "search" : "", cmdPos: kind === "cmd", first: kind === "search", mode: "search" };
      stages.push(s);
      return s;
    };
    let stage = newStage(0, "search");
    const afterSpaces = (i) => { while (i < n && isSpace(src[i])) i++; return i; };
    const push = (kind, start, end, cls) => { const t = { kind, text: src.slice(start, end), start, end, cls: cls || "" }; toks.push(t); return t; };
    const classifyWord = (t) => {
      const lower = t.text.toLowerCase();
      if (stage.cmdPos) {
        stage.cmdPos = false;
        stage.cmd = lower;
        stage.mode = EVAL_CMDS.has(lower) ? "eval" : "search";
        t.cls = vocab && vocab.commands.has(lower) ? "k-cmd" : "";
        return;
      }
      if (stage.first) {
        stage.first = false;
        if (lower === "search") { t.cls = "k-cmd"; return; }
      }
      const next = afterSpaces(t.end);
      const cmp = CMP_RE.exec(src.slice(next, next + 2));
      if (cmp) {
        // field=value, field>=10, an option's name=value, eval's target.
        if (cmp[1] !== "=" || stage.mode === "eval") t.cls = "k-field";
        else if (stage.cmd === "search") t.cls = SEARCH_OPTS.includes(lower) ? "k-opt" : "k-field";
        else t.cls = vocab && (vocab.options[stage.cmd] || []).includes(lower) ? "k-opt" : "k-field";
        return;
      }
      if (src[next] === "(" && vocab && (vocab.functions.has(lower) || vocab.aggregations.has(lower) || (vocab.percentiles && vocab.percentiles.test(lower)))) { t.cls = "k-fn"; return; }
      if (vocab && vocab.keywords.has(lower)) {
        // AND, OR and NOT are keywords in a search only in capitals, as the parser reads them.
        const logical = lower === "and" || lower === "or" || lower === "not";
        if (!logical || stage.mode === "eval" || t.text === t.text.toUpperCase()) { t.cls = "k-kw"; return; }
      }
      if (/^-?\d+(\.\d+)?$/.test(t.text)) t.cls = "k-num";
    };
    let i = 0;
    while (i < n) {
      const c = src[i];
      if (isSpace(c)) { const j = afterSpaces(i); push("ws", i, j); i = j; continue; }
      if (c === "|") {
        push("pipe", i, i + 1, "k-pipe");
        stage.end = i;
        i++;
        stage = newStage(i, "cmd");
        continue;
      }
      if (c === "[") {
        push("lbr", i, i + 1, "k-sub");
        stack.push(stage);
        depth++;
        i++;
        stage = newStage(i, stage.cmd === "appendpipe" ? "cmd" : "search");
        continue;
      }
      if (c === "]") {
        push("rbr", i, i + 1, "k-sub");
        if (stack.length) { stage.end = i; stage = stack.pop(); depth--; }
        i++;
        continue;
      }
      if (c === "\"") {
        let j = i + 1;
        while (j < n && src[j] !== "\"") { if (src[j] === "\\" && j + 1 < n) j++; j++; }
        j = Math.min(j + 1, n);
        push("str", i, j, "k-str");
        i = j;
        continue;
      }
      if (c === "`") {
        let j = src.indexOf("`", i + 1);
        j = j < 0 ? n : j + 1;
        push("macro", i, j, "k-macro");
        i = j;
        continue;
      }
      if (c === "(" || c === ")" || c === ",") { push(c === "," ? "comma" : c === "(" ? "lp" : "rp", i, i + 1); i++; continue; }
      if (stage.mode === "eval") {
        if (c === "'") {
          let j = src.indexOf("'", i + 1);
          j = j < 0 ? n : j + 1;
          push("quoted", i, j, "k-field");
          i = j;
          continue;
        }
        if (isDigit(c) || (c === "." && isDigit(src[i + 1] || ""))) {
          let j = i;
          while (j < n && (isDigit(src[j]) || src[j] === ".")) j++;
          if ((src[j] === "e" || src[j] === "E") && (isDigit(src[j + 1] || "") || ((src[j + 1] === "+" || src[j + 1] === "-") && isDigit(src[j + 2] || "")))) { j += 2; while (j < n && isDigit(src[j])) j++; }
          push("num", i, j, "k-num");
          i = j;
          continue;
        }
        const op = EVAL_OPS.find((o) => src.startsWith(o, i));
        if (op) { push("op", i, i + op.length); i += op.length; continue; }
        if (isIdentStart(c)) {
          let j = i + 1;
          while (j < n && isIdent(src[j])) j++;
          const t = push("word", i, j);
          i = j;
          classifyWord(t);
          continue;
        }
        push("op", i, i + 1);
        i++;
        continue;
      }
      const op = SEARCH_OPS.find((o) => src.startsWith(o, i));
      if (op) { push("op", i, i + op.length); i += op.length; continue; }
      let j = i;
      while (j < n && isWordChar(src, j)) j++;
      if (j === i) { push("op", i, i + 1); i++; continue; }
      const t = push("word", i, j);
      i = j;
      classifyWord(t);
    }
    return { toks, stages };
  }

  // stageAt is the innermost stage holding a position.
  function stageAt(stages, pos) {
    let best = null;
    for (const s of stages) {
      if (s.start <= pos && pos <= s.end && (!best || s.depth > best.depth || (s.depth === best.depth && s.start >= best.start))) best = s;
    }
    return best;
  }

  // The parser reports byte offsets; the textarea counts UTF-16 units.
  function byteToIndex(src, bytePos) {
    let bytes = 0;
    for (let i = 0; i < src.length; i++) {
      if (bytes >= bytePos) return i;
      const cp = src.codePointAt(i);
      bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
      if (cp >= 0x10000) i++;
    }
    return src.length;
  }

  // ---- the editor -----------------------------------------------------------
  const PARSE_DELAY = 350;
  const KIND_LABEL = { command: "command", option: "option", field: "field", function: "function", aggregation: "function" };
  const METRICS = ["fontFamily", "fontSize", "fontWeight", "fontStyle", "lineHeight", "letterSpacing", "wordSpacing", "textIndent", "tabSize",
    "paddingTop", "paddingRight", "paddingBottom", "paddingLeft", "borderTopWidth", "borderRightWidth", "borderBottomWidth", "borderLeftWidth", "borderRadius"];

  class Editor {
    constructor(ta, opts) {
      this.ta = ta;
      this.opts = opts || {};
      this.error = null; // {pos, msg} from the last parse that failed
      this.parseSeq = 0;
      this.parseTimer = null;
      this.scanned = null;
      this.list = null; // the open completion: {items, index, wordStart, caret, forced}
      this.skipComplete = false;
      this.scopeFields = { key: "", names: [], loading: false };
      this.origTitle = ta.getAttribute("title");

      // <div.spl-editor><div.spl-box><pre.spl-hl/><textarea/></div><div.spl-note/></div>
      // takes the textarea's place; a textarea not yet in the page is
      // wrapped where it is, and the caller places editor.el instead.
      const wrap = document.createElement("div");
      wrap.className = "spl-editor";
      const box = document.createElement("div");
      box.className = "spl-box";
      const hl = document.createElement("pre");
      hl.className = "spl-hl";
      hl.setAttribute("aria-hidden", "true");
      if (ta.parentNode) ta.parentNode.insertBefore(wrap, ta);
      box.append(hl, ta);
      wrap.append(box);
      ta.classList.add("spl-input");
      ta.setAttribute("aria-autocomplete", "list");
      ta.setAttribute("aria-haspopup", "listbox");
      ta.setAttribute("aria-expanded", "false");
      if (this.opts.note) this.note = this.opts.note;
      else {
        this.note = document.createElement("div");
        this.note.className = "spl-note";
        this.note.hidden = true;
        wrap.append(this.note);
      }
      this.el = wrap; this.wrap = wrap; this.box = box; this.hl = hl;

      // Callers set .value from code (a click in the rail, a link's
      // query); the layer follows those too, through the instance's own
      // value property over the element's.
      const desc = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value");
      const self = this;
      Object.defineProperty(ta, "value", {
        configurable: true,
        get() { return desc.get.call(this); },
        set(v) { desc.set.call(this, v); self.changed(); },
      });

      ta.addEventListener("input", () => {
        this.changed();
        if (this.skipComplete) { this.skipComplete = false; return; }
        this.complete(false);
      });
      ta.addEventListener("scroll", () => this.syncScroll());
      ta.addEventListener("keydown", (e) => this.onKey(e));
      ta.addEventListener("keyup", (e) => { if (this.list && !["ArrowUp", "ArrowDown", "Enter", "Tab", "Escape"].includes(e.key)) this.complete(this.list.forced); });
      ta.addEventListener("click", () => { if (this.list) this.complete(this.list.forced); });
      ta.addEventListener("blur", () => this.closeList());
      // Laid out, resized by its grip or its dialog, grown by autosize:
      // the layer takes the box's metrics again each time.
      new ResizeObserver(() => { if (ta.isConnected) { this.syncMetrics(); this.syncScroll(); } }).observe(ta);
      editors.add(this);
      this.render();
      loadVocab();
      if (ta.value.trim()) this.scheduleParse();
    }

    // changed: the text is different; repaint now, parse soon. A
    // vocabulary that could not be fetched (the page loaded signed out)
    // is asked for again.
    changed() {
      if (!vocab) loadVocab();
      this.render();
      this.scheduleParse();
    }

    // syncMetrics copies the textarea's text metrics onto the layer so
    // both wrap at the same places, whatever stylesheet sizes the box.
    syncMetrics() {
      const cs = getComputedStyle(this.ta), st = this.hl.style;
      for (const p of METRICS) st[p] = cs[p];
      this.box.style.borderRadius = cs.borderRadius;
      // A scrollbar narrows the textarea's text; the layer stays as wide as the text.
      st.right = Math.max(0, this.ta.offsetWidth - this.ta.clientWidth - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth)) + "px";
    }
    syncScroll() { this.hl.scrollTop = this.ta.scrollTop; this.hl.scrollLeft = this.ta.scrollLeft; }

    // render paints the layer: every token in its colour, the failing
    // stage underlined, a marker at the caret when the completion list
    // needs to know where that is.
    render(markerAt) {
      const src = this.ta.value;
      this.scanned = scan(src);
      const { toks, stages } = this.scanned;
      let errStart = -1, errEnd = -1;
      if (this.error && this.error.pos != null) {
        const s = stageAt(stages, Math.min(byteToIndex(src, this.error.pos), src.length));
        if (s) { errStart = s.start; errEnd = s.end; }
      }
      const frag = document.createDocumentFragment();
      let parent = frag, errSpan = null;
      const mk = (t, cls) => {
        if (!cls) return document.createTextNode(t);
        const sp = document.createElement("span");
        sp.className = cls; sp.textContent = t;
        return sp;
      };
      const emit = (text, start, cls) => {
        if (markerAt != null && start <= markerAt && markerAt <= start + text.length) {
          const cut = markerAt - start;
          if (cut > 0) parent.append(mk(text.slice(0, cut), cls));
          const m = document.createElement("span");
          m.className = "spl-caret";
          parent.append(m);
          markerAt = null;
          if (cut < text.length) parent.append(mk(text.slice(cut), cls));
          return;
        }
        parent.append(mk(text, cls));
      };
      for (const t of toks) {
        if (errSpan && t.start >= errEnd) { parent = frag; errSpan = null; errStart = -1; }
        if (errStart >= 0 && !errSpan && t.kind !== "ws" && t.start >= errStart && t.start < errEnd) {
          errSpan = document.createElement("span");
          errSpan.className = "k-err";
          if (this.error.msg) errSpan.title = this.error.msg;
          frag.append(errSpan);
          parent = errSpan;
        }
        emit(t.text, t.start, t.cls);
      }
      if (markerAt != null) emit("", src.length, "");
      // A trailing newline shows as an empty line in the textarea; a
      // zero-width space makes the layer draw that line too.
      frag.append(document.createTextNode("​"));
      this.hl.replaceChildren(frag);
      this.syncMetrics();
      this.syncScroll();
    }

    // ---- the live parse ----
    scheduleParse() {
      clearTimeout(this.parseTimer);
      if (this.opts.parse === false) return;
      if (!this.ta.value.trim()) { this.setError(null); return; }
      this.parseTimer = setTimeout(() => this.parse(), PARSE_DELAY);
    }
    async parse() {
      const query = this.ta.value;
      const seq = ++this.parseSeq;
      let res;
      try { res = await api("/api/parse", { body: { query }, noAuthRedirect: true }); } catch (e) { return; }
      if (seq !== this.parseSeq || this.ta.value !== query) return;
      if (res.ok) { this.setError(null); return; }
      const b = res.body || {};
      if (b.kind === "parse" || b.kind === "macro") {
        // A macro's expansion moves the positions; underline nothing then.
        const pos = b.kind === "parse" && typeof b.pos === "number" && !query.includes("`") ? b.pos : null;
        this.setError({ pos, msg: String(b.error || "does not parse").split("\n")[0] });
      } else this.setError(null);
    }
    setError(err) {
      if (!err && !this.error) return;
      this.error = err;
      this.note.textContent = err ? err.msg : "";
      this.note.hidden = !err;
      this.wrap.classList.toggle("has-error", !!err);
      // The message on hover too, in place of the box's own help while it stands.
      if (err) this.ta.title = err.msg;
      else if (this.origTitle != null) this.ta.title = this.origTitle;
      else this.ta.removeAttribute("title");
      this.render();
    }

    // ---- completion ----
    // fieldNames: the caller's (the fields rail's, a panel result's)
    // and, unless turned off, those of the query's index and sourcetype
    // terms from GET /api/fields, fetched once per scope while the list
    // is open.
    fieldNames() {
      const names = new Set(this.opts.fields ? this.opts.fields() || [] : []);
      if (this.opts.scopeFields !== false) {
        const key = this.scopeKey();
        if (key !== this.scopeFields.key) {
          this.scopeFields = { key, names: [], loading: true };
          api("/api/fields?" + key, { noAuthRedirect: true }).then(({ ok, body }) => {
            if (this.scopeFields.key !== key) return;
            this.scopeFields.loading = false;
            this.scopeFields.names = ok && body.fields ? body.fields.map((f) => f.name) : [];
            if (this.list) this.complete(this.list.forced);
          }, () => { this.scopeFields.loading = false; });
        }
        for (const n of this.scopeFields.names) names.add(n);
      }
      return [...names];
    }
    scopeKey() {
      const q = this.ta.value, i = window.Logline.findFirstPipe(q);
      const head = i < 0 ? q : q.slice(0, i);
      const p = new URLSearchParams();
      const re = /(?:^|\s)(index|sourcetype)=("(?:[^"\\]|\\.)*"|\S+)/g;
      let m;
      while ((m = re.exec(head))) {
        let v = m[2];
        if (v.startsWith("\"")) v = v.slice(1, -1).replace(/\\(.)/g, "$1");
        p.append(m[1], v);
      }
      p.set("earliest", "-24h"); p.set("latest", "now");
      return p.toString();
    }

    // context says what the caret is after: the stage, the word being
    // typed and whether it is in command position, after BY, or after
    // an = or AS (a value or a new name, which nothing completes).
    context() {
      const ta = this.ta;
      if (ta.selectionStart !== ta.selectionEnd) return null;
      const caret = ta.selectionStart, src = ta.value;
      const { toks, stages } = this.scanned || scan(src);
      const stage = stageAt(stages, caret);
      if (!stage) return null;
      let word = null, wordStart = caret;
      const idx = toks.findIndex((t) => t.start < caret && caret <= t.end);
      if (idx >= 0 && toks[idx].kind === "word") { word = toks[idx]; wordStart = word.start; }
      else if (idx >= 0 && toks[idx].kind !== "ws") return null; // inside a string, a bracket, an operator
      // The tokens of this stage before the word, whitespace aside.
      const before = [];
      for (const t of toks) {
        if (t.end > wordStart) break;
        if (t.start >= stage.start && t.kind !== "ws") before.push(t);
      }
      const prev = before[before.length - 1];
      const prevText = prev ? prev.text.toLowerCase() : "";
      return {
        stage, word: word ? word.text : "", wordStart, caret,
        commandPos: before.length === 0 && (stage.cmd !== "search" || src[stage.start - 1] === "|"),
        afterBy: !!prev && prev.kind === "word" && ["by", "over", "sortby"].includes(prevText),
        // After an = comes a value (an option's, a term's), which nothing
        // completes; in eval and where an expression follows instead.
        afterEq: !!prev && prev.kind === "op" && prev.text === "=" && stage.mode !== "eval",
        afterAs: !!prev && prev.kind === "word" && prevText === "as",
      };
    }

    candidates(ctx) {
      if (!vocab) return [];
      const word = ctx.word.toLowerCase();
      const out = [];
      const add = (kind, names, insert) => {
        for (const n of names) if (n.toLowerCase().startsWith(word)) out.push({ kind, label: n, insert: insert(n) });
      };
      if (ctx.afterEq || ctx.afterAs) return [];
      if (ctx.commandPos) { add("command", vocab.lists.commands, (n) => n + " "); return out; }
      const cmd = ctx.stage.cmd;
      if (!ctx.afterBy) add("option", cmd === "search" ? SEARCH_OPTS : vocab.options[cmd] || [], (n) => n + "=");
      add("field", this.fieldNames().sort(), (n) => n);
      if (!ctx.afterBy) {
        if (EVAL_CMDS.has(cmd)) add("function", vocab.lists.functions, (n) => n + "(");
        if (AGG_CMDS.has(cmd)) add("aggregation", vocab.lists.aggregations, (n) => n + "(");
      }
      return out;
    }

    // complete opens or refreshes the list: on its own while a word is
    // being typed, for any position with Ctrl+Space (forced). Nothing
    // is chosen until an arrow key or Tab, so Enter keeps its meaning
    // (the search runs) for someone typing straight through.
    complete(forced) {
      const ctx = this.context();
      if (!vocab) loadVocab();
      if (!ctx || !vocab) { this.closeList(); return; }
      const min = ctx.commandPos ? 1 : 2;
      if (!forced && ctx.word.length < min) { this.closeList(); return; }
      let items = this.candidates(ctx);
      if (!forced && items.length === 1 && items[0].label.toLowerCase() === ctx.word.toLowerCase()) items = [];
      if (!items.length) { this.closeList(); return; }
      items = items.slice(0, 12);
      const keep = this.list && this.list.index >= 0 && this.list.items[this.list.index] ? this.list.items[this.list.index].label : "";
      let index = items.findIndex((x) => x.label === keep);
      if (index < 0) index = forced ? 0 : -1;
      this.list = { items, index, wordStart: ctx.wordStart, caret: ctx.caret, forced };
      this.showList();
    }
    showList() {
      const box = listBox();
      box.replaceChildren();
      this.list.items.forEach((it, i) => {
        const row = document.createElement("div");
        row.className = "spl-item" + (i === this.list.index ? " active" : "");
        row.id = "spl-item-" + i;
        row.setAttribute("role", "option");
        row.setAttribute("aria-selected", i === this.list.index ? "true" : "false");
        const name = document.createElement("span"); name.className = "name"; name.textContent = it.label;
        const kind = document.createElement("span"); kind.className = "kind"; kind.textContent = KIND_LABEL[it.kind] || it.kind;
        row.append(name, kind);
        row.addEventListener("mousedown", (e) => { e.preventDefault(); this.list.index = i; this.accept(); });
        box.append(row);
      });
      box.hidden = false;
      box.owner = this;
      this.ta.setAttribute("aria-expanded", "true");
      this.ta.setAttribute("aria-controls", box.id);
      if (this.list.index >= 0) this.ta.setAttribute("aria-activedescendant", "spl-item-" + this.list.index);
      else this.ta.removeAttribute("aria-activedescendant");
      // Under the caret: a marker in the layer says where that is.
      this.render(this.list.caret);
      const m = this.hl.querySelector(".spl-caret");
      const r = m ? m.getBoundingClientRect() : this.ta.getBoundingClientRect();
      const lineH = parseFloat(getComputedStyle(this.ta).lineHeight) || 20;
      const w = box.offsetWidth, h = box.offsetHeight;
      const left = Math.min(r.left, window.innerWidth - w - 8);
      let top = r.top + lineH + 2;
      if (top + h > window.innerHeight - 8) top = r.top - h - 2;
      box.style.left = Math.max(8, left) + "px";
      box.style.top = Math.max(8, top) + "px";
      const active = box.children[this.list.index];
      if (active) active.scrollIntoView({ block: "nearest" });
    }
    closeList() {
      if (!this.list) return;
      this.list = null;
      const box = listBox();
      if (box.owner === this) { box.hidden = true; box.owner = null; }
      this.ta.setAttribute("aria-expanded", "false");
      this.ta.removeAttribute("aria-activedescendant");
      this.render();
    }
    accept() {
      const l = this.list;
      if (!l) return;
      const it = l.items[Math.max(0, l.index)];
      const ta = this.ta, src = ta.value;
      let insert = it.insert;
      if (insert.endsWith(" ") && src[l.caret] === " ") insert = insert.slice(0, -1);
      ta.value = src.slice(0, l.wordStart) + insert + src.slice(l.caret);
      const at = l.wordStart + insert.length;
      ta.setSelectionRange(at, at);
      this.closeList();
      this.skipComplete = true;
      ta.dispatchEvent(new Event("input", { bubbles: true }));
      this.skipComplete = false;
      ta.focus();
    }
    onKey(e) {
      if (e.ctrlKey && (e.code === "Space" || e.key === " ")) { e.preventDefault(); this.complete(true); return; }
      if (!this.list) return;
      const n = this.list.items.length;
      switch (e.key) {
        case "ArrowDown":
          this.list.index = (this.list.index + 1) % n;
          this.showList();
          break;
        case "ArrowUp":
          this.list.index = this.list.index < 0 ? n - 1 : (this.list.index + n - 1) % n;
          this.showList();
          break;
        case "Tab":
          if (e.shiftKey) return;
          this.accept();
          break;
        case "Enter":
          if (e.shiftKey) return;
          if (this.list.index < 0) { this.closeList(); return; } // nothing chosen: Enter is the form's
          this.accept();
          break;
        case "Escape":
          this.closeList();
          break;
        default:
          return;
      }
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }

  // One list box for every editor on the page, fixed over everything.
  let box = null;
  function listBox() {
    if (box) return box;
    box = document.createElement("div");
    box.className = "spl-complete";
    box.id = "spl-complete";
    box.setAttribute("role", "listbox");
    box.hidden = true;
    document.body.append(box);
    return box;
  }
  document.addEventListener("mousedown", (e) => { if (box && !box.hidden && box.owner && !box.contains(e.target) && e.target !== box.owner.ta) box.owner.closeList(); });
  window.addEventListener("resize", () => { for (const ed of editors) { if (ed.ta.isConnected) { ed.syncMetrics(); if (ed.list) ed.showList(); } else editors.delete(ed); } });

  // attach puts the editor over a textarea. opts.fields() returns the
  // field names to complete (the fields rail's, a result's columns);
  // opts.scopeFields false leaves out the fields of the query's index
  // and sourcetype terms; opts.parse false turns the live parse off;
  // opts.note is an element to show the parse message in, otherwise
  // one is made under the box.
  function attach(textarea, opts) { return new Editor(textarea, opts); }

  window.LoglineEditor = { attach, scan, loadVocab };
})();
