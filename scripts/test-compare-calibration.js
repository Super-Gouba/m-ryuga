// Run with: node --test scripts/test-compare-calibration.js
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const React = require('react');
const { transformWithEsbuild } = require('vite');

test('calibration locks both files and duplicate requests until the receipt and rematch settle', async () => {
  const slots = [];
  let cursor, Page;
  const hooks = { ...React,
    useState(initial) {
      const i = cursor++;
      if (!(i in slots)) slots[i] = typeof initial === 'function' ? initial() : initial;
      return [slots[i], value => { slots[i] = value; }];
    },
    useRef(initial) { return slots[cursor++] ||= { current: initial }; },
    useEffect() {},
  };
  const pair = { callId: 'call', offsetUs: 10 };
  const files = ['a', 'b', 'c'].map(fileId => ({ fileId, fileName: fileId }));
  const messages = [], matches = [], writes = [];
  let receipt, rematch;
  const app = {
    useStore: () => ({ state: { files, calls: [] }, showToast: (...args) => messages.push(args) }),
    registerPages: pages => { Page = pages.ComparePage; }, trunc: x => x,
    api: {
      compareCalibrate: (...args) => { writes.push(args); return new Promise(resolve => { receipt = resolve; }); },
      compareRun: (...args) => { matches.push(args); return matches.length === 1 ? { ok: true, pairs: [pair] } : new Promise(resolve => { rematch = resolve; }); },
    },
  };
  const file = require.resolve('../src/renderer/pages/compare.jsx');
  const { code } = await transformWithEsbuild(fs.readFileSync(file, 'utf8'), file, { format: 'cjs', jsx: 'transform' });
  new Function('require', code)(id => id === 'react' ? hooks : app);
  function render() {
    cursor = 0;
    const nodes = [];
    function visit(node) {
      if (!React.isValidElement(node)) return;
      nodes.push(node);
      React.Children.forEach(node.props.children, visit);
    }
    visit(Page());
    return { selects: nodes.filter(n => n.type === 'select').map(n => n.props),
      button: label => nodes.find(n => n.type === 'button' && n.props.children === label)?.props };
  }
  const change = (select, value) => select.onChange({ target: { value } });
  const initial = render();
  change(initial.selects[0], 'a'); change(initial.selects[1], 'b');
  await render().button('开始匹配').onClick();
  const ready = render();
  const pending = ready.button('按此校准 B').onClick();
  await ready.button('按此校准 B').onClick();
  change(ready.selects[1], 'c');
  await ready.button('开始匹配').onClick();
  assert.deepEqual(writes, [['b', 10]]);
  const locked = render();
  assert.ok(locked.selects.slice(0, 2).every(s => s.disabled));
  assert.ok(locked.button('按此校准 B').disabled);
  receipt({ ok: true });
  await Promise.resolve();
  assert.equal(messages.at(-1)[0], 'ok');
  assert.match(messages.at(-1)[1], /已校准文件 B/);
  change(ready.selects[0], 'c');
  assert.deepEqual(render().selects.slice(0, 2).map(s => [s.value, s.disabled]), [['a', true], ['b', true]]);
  assert.deepEqual(matches, [['a', 'b'], ['a', 'b']]);
  rematch({ ok: true, pairs: [pair] });
  await pending;
  const retry = render();
  assert.ok(retry.selects.slice(0, 2).every(s => !s.disabled));
  const failed = retry.button('按此校准 B').onClick();
  receipt({ ok: false, error: '校准未写入' });
  await failed;
  assert.deepEqual(messages.at(-1), ['err', '校准未写入']);
  change(render().selects[1], 'c');
  assert.equal(render().selects[1].value, 'c');
});
