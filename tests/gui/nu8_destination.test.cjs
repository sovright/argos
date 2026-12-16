const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('gui/src/main.js', 'utf8');
const html = fs.readFileSync('gui/src/index.html', 'utf8');

const destinationHelpers = source.slice(
  source.indexOf('function selectsPqDestination('),
  source.indexOf('async function validateDestination('),
);

async function checkDestination(receiverFlags, expectedStatus = 'success') {
  const start = source.indexOf('async function validateDestination()');
  const end = source.indexOf('\n}\n', start) + 3;
  assert.ok(start !== -1 && end > start);
  const values = { 'destination-input': ' u1fixture ', 'network-select': 'mainnet' };
  const statuses = [];
  const validate = vm.runInNewContext(`${destinationHelpers}${source.slice(start, end)}; validateDestination`, {
    $: id => ({ value: values[id] }),
    invoke: async (command, input) => {
      assert.equal(command, 'validate_address');
      assert.equal(input.address, 'u1fixture');
      assert.equal(input.network, 'mainnet');
      return { destination_ok: true, ...receiverFlags };
    },
    setStatus: (...args) => statuses.push(args),
  });
  await validate();
  assert.equal(statuses.length, 1);
  const [id, text, status] = statuses[0];
  assert.equal(id, 'config-status');
  assert.equal(status, expectedStatus);
  return text;
}

test('pre-scan validation accepts an Orchard-only receiver and identifies its Ironwood use', async () => {
  const message = await checkDestination({ has_orchard: true, has_sapling: false });
  assert.match(message, /receivers: Orchard\./);
  assert.match(message, /Ironwood uses the Orchard receiver from NU8/);
});

test('pre-scan validation accepts a Sapling-only receiver pending a height-aware proposal', async () => {
  const message = await checkDestination({ has_orchard: false, has_sapling: true });
  assert.match(message, /receivers: Sapling\./);
  assert.match(message, /transparent funds require an Orchard receiver from NU8/);
});

test('validation explains the public amount, destination, and lack of memo for a PQ-only receiver', async () => {
  const message = await checkDestination({ has_pq_p2sh: true }, '');
  assert.match(message, /post-quantum transparent receiver/);
  assert.match(message, /reveals the destination and amount on-chain and cannot carry a memo/);
});

test('validation still prefers a shielded receiver on an address that also has PQ-P2SH', async () => {
  const message = await checkDestination({ has_pq_p2sh: true, has_orchard: true });
  assert.match(message, /Orchard \+ Post-quantum transparent/);
  assert.match(message, /Ironwood uses the Orchard receiver/);
  assert.doesNotMatch(message, /reveals the destination/);
});

test('a custom memo for a PQ-only address stops a scan before sharing the source', async () => {
  const start = source.indexOf('$("start-scan").addEventListener("click"');
  const handlerStart = source.indexOf('async () => {', start);
  const end = source.indexOf('\n});\n', start) + 2;
  const statuses = [];
  const commands = [];
  const values = { 'destination-input': 'tu1fixture', 'network-select': 'mainnet', 'sweep-memo': 'deposit id' };
  const handler = vm.runInNewContext(`${destinationHelpers}(${source.slice(handlerStart, end)})`, {
    $: id => ({ value: values[id] }),
    state: {},
    walletFile: null,
    seedInput: { value: 'fixture seed' },
    hasSaplingScanKeys: () => false,
    scanKeySourceConflict: () => null,
    shouldShowTransparentRange: () => false,
    setStatus: (...args) => statuses.push(args),
    invoke: async command => {
      commands.push(command);
      return { destination_ok: true, has_pq_p2sh: true };
    },
  });
  await handler();
  assert.deepEqual(commands, ['validate_address']);
  assert.match(statuses[0][1], /Remove the recovery memo/);
  assert.equal(statuses[0][2], 'error');
});

test('scan balances label the column that includes both Orchard and Ironwood', () => {
  assert.match(html, /<th>Orchard \+ Ironwood<\/th>/);
});

test('sweep review shows the external payment after donation and the quoted fee', () => {
  function element() {
    return {
      children: [], style: {}, dataset: {}, textContent: '',
      appendChild(child) { this.children.push(child); },
      replaceChildren() { this.children = []; },
    };
  }
  const elements = new Map();
  const $ = id => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const start = source.indexOf('function renderSweepProposal(');
  const end = source.indexOf('\n}\n', start) + 3;
  const render = vm.runInNewContext(`${source.slice(start, end)}; renderSweepProposal`, {
    $, state: {}, fmt: String,
    document: { createElement: element, createTextNode: text => text, querySelectorAll: () => [] },
    appendCell: (row, textContent) => row.appendChild({ textContent }),
  });
  const base = { source_account: 0, gross_zatoshis: 200000, net_zatoshis: 190000, fee_zatoshis: 10000 };
  for (const isPq of [true, false]) {
    const destination = isPq ? 'tu1recipient' : 'u1recipient';
    render({
      destination_is_pq_p2sh: isPq,
      transactions: [
        { ...base, destination: 'u1internal', kind: 'shield_transparent' },
        { ...base, destination, kind: 'sweep_shielded', donation_zatoshis: 30000 },
      ],
      net_received_zatoshis: 160000, total_fee_zatoshis: 20000,
      total_donation_zatoshis: 30000, skipped_accounts: [],
      warning: isPq ? 'The receiver and amount will be public on the blockchain. No memo will be sent to this receiver.' : null,
    });
    const [internal, recipient] = $('sweep-rows').children;
    assert.equal(internal.children[1].textContent, 'Shield');
    assert.equal(internal.children[5].textContent, '190000');
    assert.equal(recipient.children[1].textContent, isPq ? 'Sweep to post-quantum transparent' : 'Sweep');
    assert.equal(recipient.children[2].title, destination);
    assert.equal(recipient.children[4].textContent, '10000');
    assert.equal(recipient.children[5].textContent, '160000');
    assert.equal(recipient.children[6].textContent, '30000');
    assert.equal(recipient.children[7].textContent, '—');
    assert.match($('sweep-summary').textContent, /Net received: 160000 after 20000 in fees/);
    assert.equal($('sweep-summary').textContent.includes('receiver and amount will be public'), isPq);
    assert.equal($('donate-amount-preview').textContent, 'Donation in this review: 30000 · Net to you: 160000.');
    assert.equal($('execute-sweep').disabled, true);
  }
});
