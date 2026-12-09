// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"strings"
	"testing"
)

func TestParseRoundTrip(t *testing.T) {
	cases := []struct{ in, want string }{
		{`index=web`, `search index=web`},
		{`search index=web status=404`, `search (index=web AND status=404)`},
		// OR binds tighter than AND, written or implied; NOT tighter than both.
		{`index=web error OR warn`, `search (index=web AND (error OR warn))`},
		{`a b OR c`, `search (a AND (b OR c))`},
		{`a OR b c`, `search ((a OR b) AND c)`},
		{`NOT a OR b`, `search (NOT a OR b)`},
		{`a AND b OR c`, `search (a AND (b OR c))`},
		{`(a b) OR c d`, `search (((a AND b) OR c) AND d)`},
		{`index=web status=500 OR status=503 NOT host=web-01`, `search (index=web AND (status=500 OR status=503) AND NOT host=web-01)`},
		{`index=web (status=500 OR status=503) NOT host=web-01`, `search (index=web AND (status=500 OR status=503) AND NOT host=web-01)`},
		{`"Failed password" NOT "invalid user"`, `search ("Failed password" AND NOT "invalid user")`},
		{`host=web* uri=/api/*`, `search (host=web* AND uri=/api/*)`},
		{`status IN (500, 502, 503)`, `search status IN (500, 502, 503)`},
		{`bytes>=1000 status!=200`, `search (bytes>=1000 AND status!=200)`},
		{`index=web earliest=-24h latest=now`, `search index=web earliest=-24h latest=now`},
		{`earliest=-7d@d`, `search earliest=-7d@d`},
		{`index=web | stats count`, `search index=web | stats count`},
		{`index=web | lookup hosts.csv host OUTPUT team, tier AS level`, `search index=web | lookup hosts host OUTPUT team, tier AS level`},
		{`index=web | lookup local=true geo ip AS clientip OUTPUTNEW country`, `search index=web | lookup geo ip AS clientip OUTPUTNEW country`},
		{`index=web | lookup hosts host`, `search index=web | lookup hosts host`},
		{`| inputlookup hosts | where tier="prod" | outputlookup prod_hosts`, `| inputlookup hosts | where (tier = "prod") | outputlookup prod_hosts`},
		{`index=web | stats count by host | join type=left overwrite=false host [| inputlookup hosts | fields host, team]`, `search index=web | stats count by host | join type=left overwrite=false host [| inputlookup hosts | fields + host, team]`},
		{`index=web | stats count by host | join host [search index=os | stats count AS os by host]`, `search index=web | stats count by host | join type=inner host [search index=os | stats count AS os by host]`},
		{`index=web | append [search index=os | stats count]`, `search index=web | append [search index=os | stats count]`},
		{`index=web [search index=os | fields host] | stats count`, `search (index=web AND [search index=os | fields + host]) | stats count`},
		{`| inputlookup hosts | return 5 host, $team, owner=team`, `| inputlookup hosts | return 5 host $team owner=team`},
		{`| inputlookup hosts | return`, `| inputlookup hosts | return 1`},
		{`| inputlookup hosts | format`, `| inputlookup hosts | format`},
		{`index=os | stats count by user | eval _key=user | outputlookup key_field=_key seen`, `search index=os | stats count by user | eval _key = user | outputlookup key_field=_key seen`},
		{`| inputlookup start=1 max=2 strict=t hosts.csv where tier=prod OR team="data"`, `| inputlookup start=1 max=2 hosts where (tier=prod OR team="data")`},
		{`index=web | stats count by host | inputlookup append=t hosts`, `search index=web | stats count by host | inputlookup append=true hosts`},
		{`index=web | stats count by host | outputlookup append=t create_empty=f override_if_empty=0 max=5 counts`, `search index=web | stats count by host | outputlookup append=true create_empty=false override_if_empty=false max=5 counts`},
		{`index=web | stats count by host | appendcols override=t maxout=2 [search index=os | stats count AS os by host]`, `search index=web | stats count by host | appendcols override=true maxout=2 [search index=os | stats count AS os by host]`},
		{`index=web | appendpipe run_in_preview=f [stats count by status | eval host="all"]`, `search index=web | appendpipe [stats count by status | eval host = "all"]`},
		{`index=web | appendpipe [| stats count]`, `search index=web | appendpipe [stats count]`},
		{`| union maxout=5 [search index=web | stats count by host], [| inputlookup hosts]`, `| union maxout=5 [search index=web | stats count by host] [| inputlookup hosts]`},
		{`index=os | union [search index=app]`, `search index=os | union [search index=app]`},
		{`| multisearch [search index=web status=500] [search index=os | eval kind="auth"]`, `| multisearch [search (index=web AND status=500)] [search index=os | eval kind = "auth"]`},
		{`index=os | selfjoin overwrite=false max=0 keepsingle=true user, src`, `search index=os | selfjoin overwrite=false max=0 keepsingle=true user, src`},
		{`index=os | transaction user, src maxspan=1h maxpause=90s`, `search index=os | transaction user, src maxspan=1h maxpause=90s`},
		{`index=web | where count > [search index=os | stats count | return $count]`, `search index=web | where (count > [search index=os | stats count | return 1 $count])`},
		{`index=web | eval ok=if([| inputlookup hosts | return 3 host], "y", "n")`, `search index=web | eval ok = if([| inputlookup hosts | return 3 host], "y", "n")`},
		{`index=os | transaction user startswith="failure" endswith=eval(action="success") keepevicted=t mvlist=t maxevents=0`, `search index=os | transaction user maxevents=0 startswith="failure" endswith=eval((action = "success")) keepevicted=true mvlist=true`},
		{`index=os | transaction startswith=eval(x>1) maxspan=-1 mvlist="a,b" connected=f`, `search index=os | transaction startswith=eval((x > 1)) mvlist="a,b" connected=false`},
		{`index=web | stats count, avg(bytes) AS avg_bytes, dc(clientip) by host, status`, `search index=web | stats count, avg(bytes) AS avg_bytes, dc(clientip) by host, status`},
		// The third round (#276).
		{`index=web | tail`, `search index=web | tail 10`},
		{`index=web | tail 3 | reverse`, `search index=web | tail 3 | reverse`},
		{`index=web | regex uri="^/api"`, `search index=web | regex uri="^/api"`},
		{`index=web | regex user!="^root$"`, `search index=web | regex user!="^root$"`},
		{`index=web | regex "\d{3}"`, `search index=web | regex _raw="\\d{3}"`},
		{`| makeresults`, `| makeresults count=1`},
		{`| makeresults count=5 annotate=t`, `| makeresults count=5 annotate=true`},
		{`| eventcount index=web index=os* summarize=f`, `| eventcount index=web index=os* summarize=false`},
		{`index=web | addtotals col=t labelfield=host label=All fieldname=sum count*`, `search index=web | addtotals row=true col=true labelfield=host label="All" fieldname="sum" count*`},
		{`index=web | addcoltotals labelfield=host bytes, count`, `search index=web | addcoltotals labelfield=host label="Total" bytes, count`},
		{`index=web | convert timeformat="%Y" ctime(_time) AS year auto(*) none(host) dur2sec(d)`, `search index=web | convert timeformat="%Y" ctime(_time) AS year auto(*) none(host) dur2sec(d)`},
		{`index=web | makemv delim="," allowempty=t tags`, `search index=web | makemv delim="," allowempty=true tags`},
		{`index=web | makemv tokenizer="(\w+)" tags`, `search index=web | makemv tokenizer="(\\w+)" tags`},
		{`index=web | nomv tags`, `search index=web | nomv tags`},
		{`index=web | strcat allrequired=t host "-" status key`, `search index=web | strcat allrequired=true host "-" status key`},
		{`index=web | addinfo`, `search index=web | addinfo`},
		{`index=web | rangemap field=status Low=0-299 high=300-999.5 one=-5`, `search index=web | rangemap field=status Low=0-299 high=300-999.5 one=-5 default="None"`},
		{`index=web | iplocation clientip`, `search index=web | iplocation clientip`},
		{`index=web | iplocation prefix=src_ allfields=true clientip`, `search index=web | iplocation prefix="src_" allfields=true clientip`},
		{`index=web | iplocation clientip allfields=t`, `search index=web | iplocation allfields=true clientip`},
		{`index=web | ioc`, `search index=web | ioc`},
		{`index=web | ioc src_ip dest_ip`, `search index=web | ioc src_ip dest_ip`},
		{`index=web | ioc field=src_ip,dest_ip type=ip,hash min_confidence=70 only=t`, `search index=web | ioc type=ip,hash min_confidence=70 only=true src_ip dest_ip`},
		{`index=web | ioc fields="url, query" feed=a,b prefix=ti_ type=DOMAIN`, `search index=web | ioc prefix="ti_" type=domain feed="a,b" url query`},
		{`index=web | delta bytes p=3`, `search index=web | delta bytes AS delta(bytes) p=3`},
		{`index=web | accum bytes AS total`, `search index=web | accum bytes AS total`},
		{`index=web | foreach matchstr=@M *_ms [eval <<FIELD>>=<<FIELD>>/1000 | eval '<<FIELD>>_s'=1]`, `search index=web | foreach *_ms [eval <<FIELD>>=<<FIELD>>/1000 | eval '<<FIELD>>_s'=1]`},
		{`index=web | timechart count | timewrap 1d series=exact`, `search index=web | timechart count | timewrap 1d align=end series=exact time_format="%Y-%m-%d"`},
		{`index=web | dedup host keepevents=t keepempty=t consecutive=t sortby -_time`, `search index=web | dedup host keepevents=true keepempty=true consecutive=true sortby -_time`},
		{`index=web | chart bins=20 count over bytes`, `search index=web | chart count over bytes bins=20`},
		{`index=web | streamstats allnum=t sum(bytes)`, `search index=web | streamstats allnum=true sum(bytes)`},
		{`index=web | stats count(eval(status>=500)) AS errors`, `search index=web | stats count(eval((status >= 500))) AS errors`},
		{`index=web | eval kb = round(bytes/1024, 2), slow = if(status>=500, "yes", "no")`, `search index=web | eval kb = round((bytes / 1024), 2), slow = if((status >= 500), "yes", "no")`},
		{`index=web | where kb > 20 AND like(uri, "/api%")`, `search index=web | where ((kb > 20) AND like(uri, "/api%"))`},
		{`index=web | where 'user name' == "bob"`, `search index=web | where ('user name' = "bob")`},
		{`index=web | eval msg = "host: " . host . "!"`, `search index=web | eval msg = ("host: " . host . "!")`},
		{`index=web | eval x = -bytes * 2 + 1`, `search index=web | eval x = ((-bytes * 2) + 1)`},
		{`index=web | eval x = 1.5 + .5`, `search index=web | eval x = (1.5 + .5)`},
		{`index=web | sort -count`, `search index=web | sort -count`},
		{`index=web | sort 5 -count, +host`, `search index=web | sort 5 -count, +host`},
		{`index=web | sort - count`, `search index=web | sort -count`},
		{`index=web | sort count desc`, `search index=web | sort -count`},
		{`index=web | sort 0 num(bytes)`, `search index=web | sort 0 +bytes`},
		{`index=web | head`, `search index=web | head 10`},
		{`index=web | head 5`, `search index=web | head 5`},
		{`index=web | head limit=7`, `search index=web | head 7`},
		{`index=web | head (status=200)`, `search index=web | head ((status = 200))`},
		{`index=web | head (status=200) keeplast=true null=t`, `search index=web | head ((status = 200)) keeplast=true null=true`},
		{`index=web | head limit=5 (bytes > 100)`, `search index=web | head ((bytes > 100)) limit=5`},
		{`index=web | head 3 (isnull(x)) keeplast=false`, `search index=web | head (isnull(x)) limit=3`},
		{`index=web | head 0`, `search index=web | head 0`},
		{`index=web | dedup host, status`, `search index=web | dedup host, status`},
		{`index=web | dedup 3 host`, `search index=web | dedup 3 host`},
		{`index=web | dedup 1 host`, `search index=web | dedup host`},
		{`index=web | dedup host sortby -bytes`, `search index=web | dedup host sortby -bytes`},
		{`index=web | dedup 2 host, uri sortby - bytes, +_time num(status)`, `search index=web | dedup 2 host, uri sortby -bytes, +_time, +status`},
		{`index=web | top 3 user`, `search index=web | top limit=3 user`},
		{`index=web | top limit=2 method by host`, `search index=web | top limit=2 method by host`},
		{`index=web | rare uri`, `search index=web | rare limit=10 uri`},
		{`index=web | top limit=3 useother=t uri`, `search index=web | top limit=3 useother=true otherstr="OTHER" uri`},
		{`index=web | top 0 otherstr=rest useother=true uri by host`, `search index=web | top limit=0 useother=true otherstr="rest" uri by host`},
		{`index=web | timechart limit=5 count by uri`, `search index=web | timechart limit=5 count by uri`},
		{`index=web | timechart limit=top5 count by uri`, `search index=web | timechart limit=5 count by uri`},
		{`index=web | timechart limit=bottom3 useother=f count by uri`, `search index=web | timechart limit=bottom3 useother=false otherstr="OTHER" count by uri`},
		{`index=web | timechart otherstr=rest count by uri`, `search index=web | timechart useother=true otherstr="rest" count by uri`},
		{`index=web | timechart limit=10 useother=true count by uri`, `search index=web | timechart count by uri`},
		{`index=web | timechart span=1d count`, `search index=web | timechart span=1d count`},
		{`index=web | timechart count by status`, `search index=web | timechart count by status`},
		{`index=web | timechart span=1h avg(bytes) AS b, max(bytes)`, `search index=web | timechart span=1h avg(bytes) AS b, max(bytes)`},
		{`index=web | bin span=12h _time`, `search index=web | bin span=12h _time`},
		{`index=web | bucket _time span=1h AS hour`, `search index=web | bin span=1h _time AS hour`},
		{`index=web | table host, status uri`, `search index=web | table host, status, uri`},
		{`index=web | fields host status`, `search index=web | fields + host, status`},
		{`index=web | fields - _raw, _indextime`, `search index=web | fields - _raw, _indextime`},
		{`index=web | fields -_raw`, `search index=web | fields - _raw`},
		{`index=web | rename bytes AS b, host as h`, `search index=web | rename bytes AS b, host AS h`},
		{`index=web | rename client* AS src_*, *agent AS *_agent`, `search index=web | rename client* AS src_*, *agent AS *_agent`},
		{`index=web | rename "a b*" AS "c*"`, `search index=web | rename a b* AS c*`},
		{`index=web | stats avg(bytes) | rename avg(bytes) AS avg_bytes`, `search index=web | stats avg(bytes) | rename avg(bytes) AS avg_bytes`},
		{`index=web | stats count(eval(status>=500)) | rename count(eval(status>=500)) AS errors`, `search index=web | stats count(eval((status >= 500))) | rename count(eval(status>=500)) AS errors`},
		{`index=web | rename count(*) AS *, x AS y`, `search index=web | rename count(*) AS *, x AS y`},
		{`index=os | rex field=_raw "for (?<who>\S+) from (?<ip>\d+)"`, `search index=os | rex field=_raw "for (?<who>\\S+) from (?<ip>\\d+)"`},
		{`index=os | rex "user=(?<u>\w+)" max_match=0`, `search index=os | rex field=_raw "user=(?<u>\\w+)" max_match=0`},
		{`index=os | rex "user=(?<u>\w+)" max_match=3`, `search index=os | rex field=_raw "user=(?<u>\\w+)" max_match=3`},
		{`index=web | rex field=uri mode=sed "s/\d+/N/g"`, `search index=web | rex field=uri mode=sed "s/\\d+/N/g"`},
		{`index=web | rex mode=SED "y/abc/xyz/"`, `search index=web | rex field=_raw mode=sed "y/abc/xyz/"`},
		{`index=web | fillnull`, `search index=web | fillnull value="0"`},
		{`index=web | fillnull value=NULL host, kbps`, `search index=web | fillnull value="NULL" host, kbps`},
		{`index=web | fillnull a "b c" value="n/a" a`, `search index=web | fillnull value="n/a" a, b c`},
		{`index=web | chart count by host`, `search index=web | chart count over host`},
		{`index=web | chart count over host`, `search index=web | chart count over host`},
		{`index=web | chart count`, `search index=web | chart count`},
		{`index=web | chart count over host by status`, `search index=web | chart count over host by status`},
		{`index=web | chart count, avg(bytes) AS b by host, status`, `search index=web | chart count, avg(bytes) AS b over host by status`},
		{`index=web | chart count by host status limit=5 useother=f`, `search index=web | chart limit=5 useother=false otherstr="OTHER" count over host by status`},
		{`index=web | chart limit=bottom2 usenull=f nullstr=none count over host by status`, `search index=web | chart limit=bottom2 usenull=false nullstr="none" count over host by status`},
		{`index=web | chart limit=top3 count over host by status`, `search index=web | chart limit=3 count over host by status`},
		{`index=app | spath`, `search index=app | spath input=_raw`},
		{`index=app | spath input=payload`, `search index=app | spath input=payload`},
		{`index=app | spath level`, `search index=app | spath input=_raw output=level path=level`},
		{`index=app | spath output=n path=a.b{}.c input=x`, `search index=app | spath input=x output=n path=a.b{}.c`},
		{`index=app | spath "@timestamp"`, `search index=app | spath input=_raw output=@timestamp path=@timestamp`},
		{`index=app | spath output=id path=catalog.book{2}{@id}`, `search index=app | spath input=_raw output=id path=catalog.book{2}{@id}`},
		{`index=web | fieldsummary`, `search index=web | fieldsummary maxvals=100`},
		{`index=web | fieldsummary maxvals=0 status, host*`, `search index=web | fieldsummary maxvals=0 status host*`},
		{`index=web | mvexpand parts`, `search index=web | mvexpand parts`},
		{`index=web | mvexpand limit=2 parts`, `search index=web | mvexpand parts limit=2`},
		{`index=web | mvexpand parts limit=0`, `search index=web | mvexpand parts`},
		{`index=web | eventstats avg(bytes) AS avg_bytes by host`, `search index=web | eventstats avg(bytes) AS avg_bytes by host`},
		{`index=web | eventstats count, dc(clientip)`, `search index=web | eventstats count, dc(clientip)`},
		{`index=web | streamstats count`, `search index=web | streamstats count`},
		{`index=web | streamstats current=f window=5 avg(bytes) AS a by host`, `search index=web | streamstats current=false window=5 avg(bytes) AS a by host`},
		{`index=web | streamstats window=5 global=false count by host`, `search index=web | streamstats window=5 global=false count by host`},
		{`index=web | streamstats window=0 global=f count`, `search index=web | streamstats count`},
		{`| stats count`, `| stats count`},
		{`index=web [search index=os | fields host]`, `search (index=web AND [search index=os | fields + host])`},
		{`index=web | transaction clientip maxspan=5m`, `search index=web | transaction clientip maxspan=5m`},
		{`index=web | search status=500`, `search index=web | search status=500`},
	}
	for _, c := range cases {
		pl, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if got := Format(pl); got != c.want {
			t.Errorf("Parse(%q)\n got: %s\nwant: %s", c.in, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct{ in, wantSub string }{
		{``, "empty search"},
		{`index=web |`, "expected a command name"},
		{`index=web | stats`, "at least one aggregation"},
		{`index=web | eval x`, "expected '='"},
		{`index=web | eval x = (1 + 2`, "expected ')'"},
		{`index=web | head five`, "expects a count"},
		{`index=web | lookup hosts`, "at least one field to match on"},
		{`index=web | lookup hosts host OUTPUT`, "OUTPUT needs at least one field"},
		{`index=web | lookup max_matches=2 hosts host`, "unknown lookup option"},
		{`| inputlookup`, "needs the table's name"},
		{`| inputlookup bogus=1 hosts`, "inputlookup option bogus is not supported yet"},
		{`index=web | join host`, "needs a [subsearch]"},
		{`index=web | join type=cross host [search index=os]`, "inner, left or outer"},
		{`index=web | join max=-1 host [search index=os]`, "join max is a count of rows"},
		{`index=web | append extendtimerange=true [search index=os]`, "append option extendtimerange is not supported yet"},
		{`index=web | append maxout=0 [search index=os]`, "append maxout is rows"},
		{`index=web | appendcols extendtimerange=true [search index=os]`, "appendcols option extendtimerange is not supported yet"},
		{`index=web | appendcols`, "appendcols needs a [subsearch]"},
		{`index=web | appendpipe []`, "the subpipeline needs a command"},
		{`index=web | union maxout=0 [search index=os]`, "union maxout is rows"},
		{`index=web | union index=os`, "union option index is not supported yet"},
		{`| multisearch [search index=web]`, "multisearch needs at least two"},
		{`| multisearch [search index=web] [search index=os | stats count]`, "not stats"},
		{`index=os | selfjoin`, "selfjoin needs the fields"},
		{`index=os | selfjoin max=-1 user`, "selfjoin max is a count"},
		{`index=os | selfjoin keep=1 user`, "unknown selfjoin option keep"},
		{`| inputlookup max=-1 hosts`, "inputlookup max is a row count"},
		{`| inputlookup hosts where`, "inputlookup's where needs search terms"},
		{`| inputlookup hosts where earliest=-1d`, "not earliest= or latest="},
		{`| inputlookup hosts extra`, "after the table's name"},
		{`index=web | outputlookup max=-2 x`, "outputlookup max is a row count"},
		{`index=os | transaction user maxspan=5x`, "the unit is s, m, h or d"},
		{`index=os | transaction user maxpause=0`, "more than zero"},
		{`index=os | transaction user delim=","`, "transaction option delim is not supported yet"},
		{`index=os | transaction user startswith=`, "takes eval(<expression>) or a quoted search"},
		{`index=os | transaction user startswith="a | b"`, "transaction startswith"},
		{`index=os | transaction user bogus=1`, "unknown transaction option bogus"},
		{`index=web | return 0 host`, "at least 1"},
		{`index=web | format "(" "("`, "six quoted strings or none, not 2"},
		{`index=web | format mvsep="," rows`, "six quoted strings"},
		{`index=web | head 5 limit=3`, "a count or limit=, not both"},
		{`index=web | head limit=3 5`, "a count or limit=, not both"},
		{`index=web | head (a=1) (b=2)`, "a single (expression)"},
		{`index=web | head (a=1`, "expected ')'"},
		{`index=web | head -2`, "count of zero or more"},
		{`index=web | head limit=-2`, "count of zero or more"},
		{`index=web | head (a=1) last=true`, "unknown head option last"},
		{`index=web | rename host`, "expected AS"},
		{`index=web | rename client* AS src`, "wildcard mismatch"},
		{`index=web | rename client AS src_*`, "wildcard mismatch"},
		{`index=web | rename a*b* AS c*`, "wildcard mismatch"},
		{`index=web | rename avg(bytes AS b`, "unbalanced parentheses"},
		{`index=web | rename AS b`, "expected AS after AS"},
		{`index=web | rex`, "needs a regular expression"},
		{`index=web | rex mode=sed "s/a/b"`, "rex mode=sed: sed expression \"s/a/b\" needs three"},
		{`index=web | rex mode=sed "s/a/b/3"`, "only the 3rd match is not supported yet"},
		{`index=web | rex mode=regex "(?<a>x)"`, "the only one is mode=sed"},
		{`index=web | rex max_match=-1 "(?<a>x)"`, "max_match needs zero"},
		{`"unterminated`, "unterminated string"},
		{`index=web status=`, "expected a value"},
		{`index=web | dedup 0 host`, "count of one or more"},
		{`index=web | top limit=-1 uri`, "limit of zero or more"},
		{`index=web | rare limit=x uri`, "needs a whole number"},
		{`index=web | timechart limit=many count by uri`, "timechart limit needs a count"},
		{`index=web | timechart limit=-2 count by uri`, "timechart limit needs a count"},
		{`index=web | timechart format=x count by uri`, "unknown option format"},
		{`index=web | dedup 3`, "at least one field"},
		{`index=web | dedup host sortby`, "sortby needs at least one field"},
		{`index=web | dedup host bogus=true`, "unknown dedup option bogus"},
		{`index=web | where 'bad`, "unterminated single-quoted"},
		{`index=web | chart by host`, "chart needs at least one aggregation"},
		{`index=web | chart count by a, b, c`, "chart takes at most two BY fields, found 3"},
		{`index=web | chart count over a by b c`, "chart OVER takes a single BY field, found 2"},
		{`index=web | chart count by a by b`, "chart takes a single BY clause"},
		{`index=web | chart count by a over b`, "chart takes OVER once, before BY"},
		{`index=web | chart count over a b`, "unexpected \"b\" after chart's split fields"},
		{`index=web | chart count over host by host`, "two different fields to split by, got host twice"},
		{`index=web | chart minspan=5 count over bytes`, "chart option minspan is not supported yet"},
		{`index=web | chart bins=0 count over bytes`, "chart bins needs one or more"},
		{`index=web | chart span=1h count`, "chart span= needs a row field"},
		{`index=web | chart count over host where count > 10`, "chart's where clause filters the columns"},
		{`index=web | chart count over host by status where median > 10`, "needs count, sum, avg, min or max, found median"},
		{`index=web | chart count over host by status where max like 10`, "needs in, notin or a comparison after max"},
		{`index=web | chart count over host by status where max > ten`, "compares with a number"},
		{`index=web | chart count over host by status where max in middle3`, "expected topN or bottomN after in"},
		{`index=web | chart count over host by status where max in top0`, "count of one or more after top or bottom"},
		{`index=web | chart count over host by status where max in top2 where min > 1`, "chart takes a single where clause"},
		{`index=web | chart nolimit=1 count`, "unknown chart option nolimit"},
		{`index=web | chart limit=most count over a by b`, "chart limit needs a count"},
		{`index=web | chart count by`, "BY needs at least one field"},
		{`index=app | spath output=x`, "spath output= needs a path"},
		{`index=app | spath a b`, "spath takes a single path"},
		{`index=app | spath path=a.b{x}`, "{x} is not an array index"},
		{`index=app | spath path=a.b{-1}`, "{-1} is not an array index"},
		{`index=app | spath path=book{@id}.title`, "an attribute {@...} ends the path"},
		{`index=app | spath path=book{@id}{}`, "follows an element's name and ends its step"},
		{`index=app | spath path={@id}`, "follows an element's name"},
		{`index=app | spath path=book{@1d}`, "{@1d} is not an XML attribute"},
		{`index=web | fieldsummary maxvals=-1`, "maxvals cannot be negative"},
		{`index=web | fieldsummary maxvals=x`, "needs a whole number"},
		{`index=web | fieldsummary count=1`, "unknown fieldsummary option count"},
		{`index=app | spath path=a..b`, "has an empty step"},
		{`index=app | spath path=a{`, "unbalanced {"},
		{`index=app | spath path=a}`, "unbalanced }"},
		{`index=app | spath mode=xml`, "unknown spath option mode"},
		{`index=web | mvexpand`, "mvexpand needs a field"},
		{`index=web | mvexpand a b`, "mvexpand takes a single field, found a second: b"},
		{`index=web | mvexpand a limit=-1`, "mvexpand limit needs zero"},
		{`index=web | mvexpand a limit=x`, "option limit needs a whole number"},
		{`index=web | mvexpand a max=1`, "unknown mvexpand option max"},
		{`index=web | eventstats by host`, "eventstats needs at least one aggregation"},
		{`index=web | eventstats allnum=t count`, "eventstats option allnum is not supported yet"},
		{`index=web | eventstats window=3 count`, "unknown option window"},
		{`index=web | streamstats by host`, "streamstats needs at least one aggregation"},
		{`index=web | streamstats window=-1 count`, "streamstats window needs zero"},
		{`index=web | streamstats window=many count`, "option window needs a whole number"},
		{`index=web | tail -1`, "tail expects a count of zero or more"},
		{`index=web | tail 3 4`, "tail takes no arguments"},
		{`index=web | reverse x`, "reverse takes no arguments"},
		{`index=web | regex`, "regex needs a regular expression"},
		{`index=web | regex a="("`, "regex: error parsing regexp"},
		{`| makeresults count=0`, "makeresults count needs one or more"},
		{`| makeresults format=csv`, "makeresults option format is not supported yet"},
		{`| makeresults 3`, "makeresults takes options only"},
		{`| eventcount report_size=t`, "eventcount option report_size is not supported yet"},
		{`index=web | addtotals bogus=1`, "unknown addtotals option bogus"},
		{`index=web | convert`, "convert needs at least one conversion"},
		{`index=web | convert bogus(x)`, "convert expects a conversion"},
		{`index=web | convert none(x) AS y`, "none() takes no AS"},
		{`index=web | makemv delim="," tokenizer="x" f`, "makemv takes delim= or tokenizer=, not both"},
		{`index=web | makemv setsv=t f`, "makemv option setsv is not supported yet"},
		{`index=web | makemv`, "makemv needs a field"},
		{`index=web | nomv a b`, "nomv takes a single field"},
		{`index=web | strcat a`, "strcat needs at least one source and a destination"},
		{`index=web | strcat a "b"`, "the destination field, not a quoted string"},
		{`index=web | rangemap low=1-2`, "rangemap needs field="},
		{`index=web | rangemap field=x`, "rangemap needs at least one"},
		{`index=web | rangemap field=x low=a-b`, "needs <low>-<high> numbers"},
		{`index=web | rangemap field=x low=5-1`, "ends below its start"},
		{`index=web | iplocation`, "iplocation needs a field"},
		{`index=web | iplocation a b`, "takes a single field"},
		{`index=web | iplocation clientip AS loc`, "takes no AS"},
		{`index=web | iplocation lang=de clientip`, "lang is not supported yet"},
		{`index=web | iplocation size=1 clientip`, "unknown iplocation option size"},
		{`index=web | ioc type=ipv7 src`, "ioc type ipv7"},
		{`index=web | ioc min_confidence=101 src`, "min_confidence is a whole number from 0 to 100"},
		{`index=web | ioc src*`, "without wildcards"},
		{`index=web | ioc limit=3 src`, "unknown ioc option limit"},
		{`index=web | delta x p=0`, "delta p needs one or more"},
		{`index=web | accum`, "accum needs a field"},
		{`index=web | foreach x`, "foreach needs a [subsearch]"},
		{`index=web | foreach x [eval a=1`, "unclosed '['"},
		{`index=web | foreach mode=json_array x [eval a=1]`, "foreach mode=json_array is not supported yet"},
		{`index=web | timewrap`, "timewrap needs a span"},
		{`index=web | timewrap 1d align=start`, "timewrap align needs end or now"},
		{`index=web | dedup host bogus=1`, "unknown dedup option bogus"},
		{`index=web | streamstats reset_on_change=true count`, "reset_on_change needs BY fields"},
		{`index=web | streamstats reset_before="(status >" count`, "streamstats reset_before:"},
		{`index=web | streamstats reset_after="" count`, "streamstats reset_after: needs an expression"},
		{`index=web | streamstats reset_before="a=1 b" count`, "unexpected \"b\" after the expression"},
		{`index=web | streamstats time_window=1h window=3 count`, "window= or time_window=, not both"},
		{`index=web | streamstats limit=2 count`, "unknown option limit"},
		{`index=web | fillnull foo=1`, "unknown fillnull option foo"},
		{`index=web | fillnull value=0 count*`, "fillnull field names cannot have wildcards yet: count*"},
		{`index=web | fillnull value=`, "expected a value for option value"},
		{`index=web | fillnull (a)`, "unexpected \"(\" in fillnull"},
	}
	for _, c := range cases {
		_, err := Parse(c.in)
		if err == nil {
			t.Errorf("Parse(%q): expected error containing %q, got nil", c.in, c.wantSub)
			continue
		}
		if !strings.Contains(err.Error(), c.wantSub) {
			t.Errorf("Parse(%q): error %q does not contain %q", c.in, err.Error(), c.wantSub)
		}
	}
}

func TestStringEscapes(t *testing.T) {
	pl, err := Parse(`index=web | rex "said \"hi\" \d+ \\ end"`)
	if err != nil {
		t.Fatal(err)
	}
	rex := pl.Commands[1].(*RexCmd)
	if rex.Regex != `said "hi" \d+ \ end` {
		t.Errorf("regex = %q", rex.Regex)
	}
}

func TestAggDefaultNames(t *testing.T) {
	pl, err := Parse(`index=web | stats count, count(status), p95(bytes), count(eval(status>=500)), sum(bytes) AS total`)
	if err != nil {
		t.Fatal(err)
	}
	st := pl.Commands[1].(*StatsCmd)
	want := []string{"count", "count(status)", "p95(bytes)", "count(eval((status >= 500)))", "total"}
	for i, a := range st.Aggs {
		if got := a.DefaultName(); got != want[i] {
			t.Errorf("agg %d name = %q, want %q", i, got, want[i])
		}
	}
}

func TestParseSpathPath(t *testing.T) {
	cases := []struct {
		in   string
		want []PathStep
	}{
		{"a", []PathStep{{Key: "a"}}},
		{"a.b.c", []PathStep{{Key: "a"}, {Key: "b"}, {Key: "c"}}},
		{"a{}", []PathStep{{Key: "a"}, {Each: true}}},
		{"a{}.b", []PathStep{{Key: "a"}, {Each: true}, {Key: "b"}}},
		{"{}.b", []PathStep{{Each: true}, {Key: "b"}}},
		{"a{}{}", []PathStep{{Key: "a"}, {Each: true}, {Each: true}}},
		{"@timestamp", []PathStep{{Key: "@timestamp"}}},
	}
	for _, c := range cases {
		got, err := ParseSpathPath(c.in)
		if err != nil {
			t.Errorf("ParseSpathPath(%q): %v", c.in, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("ParseSpathPath(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("ParseSpathPath(%q) = %v, want %v", c.in, got, c.want)
				break
			}
		}
	}
	if _, err := ParseSpathPath(""); err == nil {
		t.Error("empty path: expected an error")
	}
}
