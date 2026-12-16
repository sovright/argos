const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('gui/src/main.js', 'utf8');
const html = fs.readFileSync('gui/src/index.html', 'utf8');

async function checkDestination(receiverFlags) {
  const start = source.indexOf('async function validateDestination()');
  const end = source.indexOf('\n}\n', start) + 3;
  assert.ok(start !== -1 && end > start);
  const values = { 'destination-input': ' u1fixture ', 'network-select': 'mainnet' };
  const statuses = [];
  const validate = vm.runInNewContext(`${source.slice(start, end)}; validateDestination`, {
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
  assert.equal(status, 'success');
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

test('scan balances label the column that includes both Orchard and Ironwood', () => {
  assert.match(html, /<th>Orchard \+ Ironwood<\/th>/);
});
