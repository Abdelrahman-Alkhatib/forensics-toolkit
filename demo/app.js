'use strict';
const when = (s) => (s === null || s === undefined ? '' : new Date(s * 1000).toISOString().replace('T', ' ').slice(0, 19));
const size = (n) => (n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? (n / 1e3).toFixed(1) + ' kB' : n + ' B');
const state = (s) => h('span', { class: s === 'present' ? 'muted' : s === 'deleted, lost' ? 'info' : s === 'carved' ? 'low' : 'medium', text: s[0].toUpperCase() + s.slice(1) });
const mono = (t) => h('code', { css: { 'overflow-wrap': 'anywhere' }, text: t });

const overview = async () => {
  const s = await api('summary');
  const deleted = Object.entries(s.states).filter(([k]) => k !== 'present').reduce((a, [, v]) => a + v, 0);
  return [stats([['Files found', s.items], ['Deleted or carved', deleted, 'medium'], ['Findings', s.findings.length, 'high'], ['File system', s.file_system], ['Evidence unchanged', s.unchanged ? 'Yes' : 'No', s.unchanged ? 'ok' : 'critical']]),
    h('div', { class: 'grid' }, panel('What stands out', table(['Level', 'File', 'Finding'], s.findings.map((f) => [sev(f.level), f.path, f.text]), (i) => { location.hash = 'files/' + s.findings[i].id; }), { cls: 'c8', flush: true, extra: DEMO ? null : h('button', { class: 'btn go', onclick: (e) => busy(e.currentTarget, async () => { const r = await api('export', { all: true }); document.querySelector('main').prepend(h('p', { role: 'status', text: 'The report was saved to ' + r.path })); }), text: 'Write the report' }) }),
      h('div', { class: 'c4 stack' }, panel('Evidence', kv([['Image', s.image], ['Size', size(s.size)], ['Serial', s.serial], ['Cluster', s.cluster + ' bytes'], ['SHA-256', mono(s.sha256)]])),
        s.checked && panel('Checked against other tools', table(['Check', 'Result'], s.checked.map((c) => [c.check, h('span', { class: c.agree ? 'ok' : 'critical', text: c.result })])), { flush: true })))];
};

const dump = (hex) => { const b = hex.match(/../g) || [], pre = h('pre', { tabindex: 0, 'aria-label': 'First bytes of the file' }); for (let i = 0; i < b.length; i += 16) { const row = b.slice(i, i + 16); pre.append(`${i.toString(16).padStart(6, '0')}  ${row.join(' ').padEnd(48)} ${row.map((x) => { const c = parseInt(x, 16); return c > 31 && c < 127 ? String.fromCharCode(c) : '.'; }).join('')}\n`); } return pre; };
const files = async (id) => {
  const list = await api('files'), box = h('div', { class: 'c6 stack' });
  const show = async (n) => { const f = await api('file?id=' + n);
    box.replaceChildren(panel(f.path, [f.findings.length ? h('ul', { class: 'stack' }, f.findings.map((x) => h('li', { class: 'row' }, sev(x.level), h('span', { css: { flex: '1 1 15rem' }, text: x.text })))) : h('p', { class: 'ok', text: 'Nothing unusual was found.' }), f.picture && h('img', { src: f.picture, alt: 'The picture inside this file', css: { 'max-width': '100%', width: '16rem' } }),
      kv([['State', state(f.state)], ['Real type', f.type], ['Size', f.size + ' bytes'], ['Created on disk', when(f.created)], ['Last changed', when(f.modified)], ...Object.entries(f.facts).map(([k, v]) => [k, k === 'Compile time in header' ? when(v) : v]), ['Randomness', f.entropy + ' of 8'], ['MD5', mono(f.md5)], ['SHA-1', mono(f.sha1)], ['SHA-256', mono(f.sha256)]]),
      f.members.length ? [h('h3', { text: 'Inside this archive' }), table(['Name', '#Bytes', 'SHA-256'], f.members.map((m) => [m.name, m.size, mono((m.sha256 || 'locked').slice(0, 16))]))] : null, Object.keys(f.indicators).length ? [h('h3', { text: 'Addresses and commands in the content' }), kv(Object.entries(f.indicators).map(([k, v]) => [k, mono(v.join('\n'))]))] : null, f.slack && [h('h3', { text: 'Left over after the end of the file' }), h('pre', { text: f.slack })], f.text && [h('h3', { text: 'Text' }), h('pre', { text: f.text })], h('h3', { text: 'First bytes' }), dump(f.hex)])); };
  await show(id || (list.find((f) => f.level === 'high') || list[0]).id);
  return h('div', { class: 'grid' }, panel(`${list.length} files`, table(['File', 'State', 'Real type', '#Size', 'Level'], list.map((f) => [f.path, state(f.state), f.type, size(f.size), f.level ? sev(f.level) : '']), (i) => show(list[i].id).catch(fail)), { cls: 'c6', flush: true }), box);
};
const timeline = async () => {
  const rows = await api('timeline'), days = {}; rows.forEach((r) => (days[when(r.time).slice(0, 10)] ||= []).push(r));
  return [h('p', { class: 'muted', text: 'FAT stores local time without a time zone, so times are shown exactly as written on the disk.' }), ...Object.entries(days).map(([day, list]) => panel(new Date(day + 'T12:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }), h('ul', { class: 'time' }, list.map((r) => h('li', { class: r.state === 'present' ? 'low' : 'medium' }, h('div', { class: 'row' }, h('span', { class: 'num', text: when(r.time).slice(11) }), h('span', { text: r.what }), h('a', { href: '#files/' + r.id, text: r.path }), r.state !== 'present' && state(r.state), h('span', { class: 'muted small', text: r.source }))))) ))];
};
const custody = async () => {
  const box = h('div', { class: 'stack' }), draw = async (path) => { const c = await api(path); box.replaceChildren(h('p', { class: c.broken === null ? 'ok' : 'critical', role: 'status', text: c.broken === null ? 'Every entry fits the one before it.' : `Entry ${c.broken} no longer matches its hash. It was changed after it was written.` }),
    panel('Record of actions', table(['No.', 'Time (UTC)', 'Action', 'Detail', 'Previous', 'Hash'], c.entries.map((e) => [e.number, e.time.slice(0, 19).replace('T', ' '), e.action, h('span', { css: { 'overflow-wrap': 'anywhere' }, text: e.detail }), mono(e.previous.slice(0, 12)), h('code', { class: c.broken === e.number ? 'critical' : null, text: e.hash.slice(0, 12) })])), { flush: true })); };
  await draw('custody');
  return [h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => draw('tamper').catch(fail), text: 'Show what an edited entry looks like' }), h('button', { class: 'btn', onclick: () => draw('custody').catch(fail), text: 'Show the real record' })), box];
};
start('Casefile', { overview: ['Overview', overview], files: ['Files', files], timeline: ['Timeline', timeline], custody: ['Record of actions', custody] });
