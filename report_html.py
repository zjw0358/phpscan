#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""单文件 HTML 报告模板：零外部依赖，所有动态内容都做转义。"""
import html
import json
from collections import Counter
from typing import Any, Dict, List

# 超过这个数量就不预渲染卡片，改由前端在展开分组时按需生成。
LAZY_THRESHOLD = 500

CSS = """
:root{--bg:#f6f7f9;--panel:#fff;--text:#1f2430;--muted:#657083;--line:#dfe3ea;
--high:#d92d20;--medium:#e08800;--low:#4b74a8;--accent:#2563eb;--code:#f2f4f7}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--panel:#1e232b;--text:#e7ebf1;
--muted:#a3adbd;--line:#333b47;--high:#ff6b5e;--medium:#f2b13c;--low:#8db4e8;
--accent:#7aa2ff;--code:#171b21}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:24px 20px 64px}
h1{font-size:21px;margin:0 0 12px}.meta{display:flex;flex-wrap:wrap;gap:8px 18px;
color:var(--muted);font-size:12px}.meta b{color:var(--text);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
@media(max-width:820px){.cards{grid-template-columns:repeat(2,1fr)}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card h2{font-size:12px;color:var(--muted);margin:0 0 8px;font-weight:600}
.big{font-size:26px;font-weight:700;line-height:1.1}.sub{color:var(--muted);font-size:12px}
.dist{display:flex;flex-wrap:wrap;gap:6px;font-size:12px}
.pill{border:1px solid var(--line);border-radius:99px;padding:2px 8px;white-space:nowrap}
.pill.high{color:var(--high);border-color:var(--high)}.pill.medium{color:var(--medium);border-color:var(--medium)}
.pill.low{color:var(--low);border-color:var(--low)}
.rank{margin:0;padding:0;list-style:none;font-size:12px}.rank li{display:flex;justify-content:space-between;gap:8px}
.toolbar{position:sticky;top:0;z-index:5;background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:10px 12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:16px}
input[type=search]{flex:1;min-width:200px;background:var(--bg);color:var(--text);
border:1px solid var(--line);border-radius:7px;padding:7px 10px;font:inherit}
.btns{display:flex;gap:4px}.btns button{background:transparent;color:var(--muted);border:1px solid var(--line);
border-radius:6px;padding:5px 9px;font:inherit;cursor:pointer}.btns button.on{background:var(--accent);
color:#fff;border-color:var(--accent)}#count{color:var(--muted);font-size:12px;white-space:nowrap}
details.group{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:10px}
details.group>summary{cursor:pointer;padding:11px 14px;font-weight:600;word-break:break-all}
.gcount{color:var(--muted);font-weight:400;font-size:12px}
.gbody{padding:0 12px 12px}.finding{display:flex;border:1px solid var(--line);border-radius:8px;
margin-top:8px;overflow:hidden;background:var(--bg)}.finding[hidden]{display:none}
.bar{width:4px;flex:0 0 4px;background:var(--low)}.finding.sev-high .bar{background:var(--high)}
.finding.sev-medium .bar{background:var(--medium)}.fbody{padding:10px 12px;min-width:0;flex:1}
.fhead{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.rule{font-family:Menlo,Consolas,monospace;font-weight:700}.loc{color:var(--muted);font-size:12px}
.tag{border:1px solid var(--line);border-radius:4px;padding:1px 6px;font-size:11px;color:var(--muted)}
.desc{margin:6px 0;color:var(--text)}pre.code{margin:8px 0;background:var(--code);border:1px solid var(--line);
border-radius:6px;padding:8px 10px;overflow:auto;font:12px/1.5 Menlo,Consolas,monospace}
.ln{color:var(--muted);display:inline-block;min-width:3em;user-select:none}
.src.hit{background:rgba(217,45,32,.13);font-weight:600}
.chips{display:flex;flex-wrap:wrap;gap:5px;align-items:center;font-size:12px}
.chip{border:1px solid var(--line);border-radius:5px;padding:1px 7px;font-family:Menlo,Consolas,monospace}
.arrow{color:var(--muted)}.also{color:var(--muted);font-size:11px;margin-top:6px}
.empty{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:36px;text-align:center;color:var(--muted)}
.errors{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin-top:20px}
.errors h2{font-size:15px;margin:0 0 8px}.errors pre{margin:6px 0 0;white-space:pre-wrap;word-break:break-all;color:var(--muted)}
"""

JS = """
(function(){var data=JSON.parse(document.getElementById('scan-data').textContent);
var map={},details={},q=document.getElementById('q'),sev='all',eng='all',count=document.getElementById('count');
function whitelist(v,ok,d){return ok.indexOf(v)>=0?v:d}
function el(tag,cls,text){var n=document.createElement(tag);if(cls)n.className=cls;
if(text!==undefined)n.textContent=text;return n}
function codeBox(f){var pre=el('pre','code'),code=el('code'),lines=String(f.code||'').split('\\n');
var start=Math.max(1,Number(f.line||1)-lines.length+1);lines.forEach(function(s,i){
var n=start+i;code.appendChild(el('span','ln',n+' '));code.appendChild(el('span',
n===Number(f.line)?'src hit':'src',s));if(i<lines.length-1)code.appendChild(document.createTextNode('\\n'))});
pre.appendChild(code);return pre}
function makeCard(f){var art=el('article','finding sev-'+whitelist(f.severity,['high','medium','low'],'low'));
art.dataset.index=f.index;art.hidden=true;art.appendChild(el('div','bar'));var b=el('div','fbody');
var h=el('div','fhead');h.appendChild(el('span','rule',f.rule));h.appendChild(el('span','loc','line '+f.line));
h.appendChild(el('span','tag',f.engine));h.appendChild(el('span','tag',f.severity));b.appendChild(h);
b.appendChild(el('div','desc',f.desc));b.appendChild(codeBox(f));
if(f.evidence&&f.evidence.length){var c=el('div','chips');f.evidence.forEach(function(e,i){
if(i)c.appendChild(el('span','arrow',' \\u2192 '));c.appendChild(el('span','chip',e))});b.appendChild(c)}
if(f.also&&f.also.length)b.appendChild(el('div','also','also: '+f.also.join(', ')));
art.appendChild(b);return art}
function getCard(f,i){if(map[i])return map[i];var card=makeCard(f);map[i]=card;return card}
function matches(f){if(sev!=='all'&&f.severity!==sev)return false;if(eng!=='all'&&f.engine!==eng)return false;
var t=q.value.trim().toLowerCase();if(!t)return true;
return [f.path,f.rule,f.desc,f.code,(f.evidence||[]).join(' '),(f.also||[]).join(' ')]
.join(' ').toLowerCase().indexOf(t)>=0}
function load(f){var d=details[f.path];if(!d||d.dataset.loaded)return;d.dataset.loaded='1';
var body=d.querySelector('.gbody'),frag=document.createDocumentFragment();
data.findings.forEach(function(x){if(x.path!==f.path)return;var card=getCard(x,x.index);
card.hidden=!matches(x);frag.appendChild(card)});body.appendChild(frag)}
function apply(){var shown=0;var per={};data.findings.forEach(function(f){
var ok=matches(f);per[f.path]=(per[f.path]||0)+(ok?1:0);if(map[f.index])map[f.index].hidden=!ok;if(ok)shown++});
Object.keys(details).forEach(function(p){var d=details[p],n=per[p]||0;d.hidden=n===0;
d.querySelector('.gcount').textContent='('+n+')';if((q.value||sev!=='all'||eng!=='all')&&n)d.open=true;
if(d.open&&n)load(data.findings.find(function(f){return f.path===p}))});
count.textContent='\\u663e\\u793a '+shown+' / \\u5171 '+data.findings.length+' \\u6761'}
document.querySelectorAll('details.group').forEach(function(d){details[d.dataset.path]=d;
d.addEventListener('toggle',function(){if(d.open)load(data.findings.find(function(f){return f.path===d.dataset.path}))})});
data.findings.forEach(function(f){var node=document.querySelector('.finding[data-index="'+f.index+'"]');
if(node)map[f.index]=node});
q.addEventListener('input',apply);
function bind(id,key){document.getElementById(id).addEventListener('click',function(e){
var b=e.target.closest('button');if(!b)return;
if(key==='sev')sev=b.dataset.v;else eng=b.dataset.v;
[].forEach.call(b.parentNode.querySelectorAll('button'),function(x){x.classList.toggle('on',x===b)});
apply()})}
bind('sev-filter','sev');bind('eng-filter','eng');
apply()})();
"""


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ''), quote=True)


def _json_for_script(value: Any) -> str:
    """JSON 放进 <script> 时把 < 转义，避免源码里的 </script> 提前闭合标签。"""
    text = json.dumps(value, ensure_ascii=False).replace('<', '\\u003c')
    return text.replace('&', '\\u0026').replace('>', '\\u003e')


def _code_html(code: str, line: int) -> str:
    lines = str(code or '').split('\n')
    start = max(1, int(line or 1) - len(lines) + 1)
    out = []
    for offset, text in enumerate(lines):
        number = start + offset
        cls = 'src hit' if number == int(line or 1) else 'src'
        out.append('<span class="ln">%d </span><span class="%s">%s</span>' %
                   (number, cls, esc(text)))
    return '\n'.join(out)


def _card_html(item: Dict[str, Any], index: int) -> str:
    severity = item.get('severity', 'low')
    if severity not in ('high', 'medium', 'low'):
        severity = 'low'
    evidence = item.get('evidence') or []
    chips = '<span class="arrow"> → </span>'.join('<span class="chip">%s</span>' % esc(e)
                                                 for e in evidence)
    also = item.get('also') or []
    return (
        '<article class="finding sev-%s" data-index="%d">'
        '<div class="bar"></div><div class="fbody">'
        '<div class="fhead"><span class="rule">%s</span>'
        '<span class="loc">line %s</span><span class="tag">%s</span>'
        '<span class="tag">%s</span></div>'
        '<div class="desc">%s</div><pre class="code"><code>%s</code></pre>'
        '%s%s</div></article>'
    ) % (severity, index, esc(item.get('rule')), esc(item.get('line')),
         esc(item.get('engine')), esc(item.get('severity')),
         esc(item.get('desc')), _code_html(item.get('code', ''), item.get('line', 0)),
         ('<div class="chips">%s</div>' % chips) if chips else '',
         ('<div class="also">also: %s</div>' % esc(', '.join(map(str, also)))) if also else '')


def _summary_cards(summary: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    sev = Counter(f.get('severity', 'low') for f in findings)
    eng = Counter(f.get('engine', 'ast') for f in findings)
    rules = Counter(f.get('rule', '') for f in findings).most_common(5)
    return (
        '<div class="cards">'
        '<div class="card"><h2>扫描概览</h2><div class="big">%s</div>'
        '<div class="sub">文件 / 发现 / 错误：%s / %s / %s</div></div>'
        '<div class="card"><h2>严重度分布</h2><div class="dist">%s</div></div>'
        '<div class="card"><h2>命中引擎</h2><div class="dist">%s</div></div>'
        '<div class="card"><h2>规则 Top 5</h2><ul class="rank">%s</ul></div>'
        '</div>'
    ) % (
        esc(summary.get('findings', len(findings))),
        esc(summary.get('scanned', 0)), esc(summary.get('findings', len(findings))),
        esc(summary.get('errors', 0)),
        ''.join('<span class="pill %s">%s %d</span>' % (esc(k), esc(k), n)
                for k, n in sorted(sev.items())) or '<span class="sub">无</span>',
        ''.join('<span class="pill">%s %d</span>' % (esc(k), n)
                for k, n in sorted(eng.items())) or '<span class="sub">无</span>',
        ''.join('<li><span>%s</span><span>%d</span></li>' % (esc(name), n)
                for name, n in rules) or '<li class="sub">无</li>',
    )


def _errors_html(errors: List[Dict[str, Any]]) -> str:
    if not errors:
        return ''
    rows = ''.join(
        '<pre>%s — %s / %s: %s</pre>' % (
            esc(e.get('path')), esc(e.get('context')), esc(e.get('type')), esc(e.get('message')))
        for e in errors
    )
    return '<section class="errors"><h2>解析 / 读取错误 (%d)</h2>%s</section>' % (len(errors), rows)


def render(data: Dict[str, Any], *, target: str = '', mode: str = '',
           version: str = '', generated_at: str = '') -> str:
    """把 Report.as_dict() 的数据渲染成单文件 HTML。"""
    findings = list(data.get('findings') or [])
    errors = list(data.get('errors') or [])
    summary = data.get('summary') or {}

    lazy = len(findings) > LAZY_THRESHOLD
    for index, item in enumerate(findings):
        item['index'] = index
    # 与 render_text 一致：按文件分组，组内有 high 的默认展开。
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for item in findings:
        groups.setdefault(str(item.get('path', '')), []).append(item)
    group_html = []
    for path in sorted(groups):
        items = groups[path]
        has_high = any(i.get('severity') == 'high' for i in items)
        open_attr = ' open' if has_high and not lazy else ''
        group_html.append(
            '<details class="group" data-path="%s"%s>'
            '<summary>%s <span class="gcount">(%d)</span></summary><div class="gbody">'
            % (esc(path), open_attr, esc(path), len(items))
        )
        if lazy:
            group_html.append('<div class="sub">展开后加载 %d 条发现</div>' % len(items))
        else:
            group_html.extend(_card_html(item, item['index']) for item in items)
        group_html.append('</div></details>')

    if findings:
        body = ''.join(group_html)
    else:
        body = '<div class="empty">未发现可疑代码</div>'

    payload = _json_for_script({'findings': findings})
    return (
        '<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>phpscan 扫描报告</title><style>%s</style></head><body><div class="wrap">'
        '<h1>phpscan 扫描报告</h1>'
        '<div class="meta"><span>目标：<b>%s</b></span><span>时间：<b>%s</b></span>'
        '<span>模式：<b>%s</b></span><span>版本：<b>%s</b></span></div>'
        '%s'
        '<div class="toolbar"><input id="q" type="search" placeholder="搜索路径 / 规则 / 代码片段">'
        '<div class="btns" id="sev-filter"><button data-v="all" class="on">全部</button>'
        '<button data-v="high">high</button><button data-v="medium">medium</button>'
        '<button data-v="low">low</button></div>'
        '<div class="btns" id="eng-filter"><button data-v="all" class="on">全部引擎</button>'
        '<button data-v="ast">ast</button><button data-v="regex">regex</button>'
        '<button data-v="sniff">sniff</button></div>'
        '<span id="count">显示 %d / 共 %d 条</span></div>'
        '%s%s'
        '<script id="scan-data" type="application/json">%s</script>'
        '<script>%s</script></div></body></html>\n'
    ) % (CSS, esc(target), esc(generated_at), esc(mode), esc(version),
         _summary_cards(summary, findings), len(findings), len(findings),
         body, _errors_html(errors), payload, JS)
