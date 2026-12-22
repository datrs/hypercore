// Usage: node interop.js <step> <directory of the core>
// A step of tests/js_interop.rs.
const assert = require('assert');
const Hypercore = require('hypercore-v11');

// Static test key pair obtained with:
//
//   const crypto = require('hypercore-crypto');
//   const keyPair = crypto.keyPair();
//   console.log("public key", keyPair.publicKey.toString('hex').match(/../g).join(' '));
//   console.log("secret key", keyPair.secretKey.toString('hex').match(/../g).join(' '));
const testKeyPair = {
    publicKey: Buffer.from([
        0x97, 0x60, 0x6c, 0xaa, 0xd2, 0xb0, 0x8c, 0x1d, 0x5f, 0xe1, 0x64, 0x2e, 0xee, 0xa5, 0x62, 0xcb,
        0x91, 0xd6, 0x55, 0xe2, 0x00, 0xc8, 0xd4, 0x3a, 0x32, 0x09, 0x1d, 0x06, 0x4a, 0x33, 0x1e, 0xe3]),
    secretKey: Buffer.from([
        0x27, 0xe6, 0x74, 0x25, 0xc1, 0xff, 0xd1, 0xd9, 0xee, 0x62, 0x5c, 0x96, 0x2b, 0x57, 0x13, 0xc3,
        0x51, 0x0b, 0x71, 0x14, 0x15, 0xf3, 0x31, 0xf6, 0xfa, 0x9e, 0xf2, 0xbf, 0x23, 0x5f, 0x2f, 0xfe,
        0x97, 0x60, 0x6c, 0xaa, 0xd2, 0xb0, 0x8c, 0x1d, 0x5f, 0xe1, 0x64, 0x2e, 0xee, 0xa5, 0x62, 0xcb,
        0x91, 0xd6, 0x55, 0xe2, 0x00, 0xc8, 0xd4, 0x3a, 0x32, 0x09, 0x1d, 0x06, 0x4a, 0x33, 0x1e, 0xe3]),
}

const largeBlock = Buffer.alloc(4096 * 3, 'a');

const steps = {
    // On whichever core is stored, instead of the test key pair's.
    async appendHelloWorldToStoredCore(core) {
        await steps.appendHelloWorld(core);
    },

    async create() {},

    async appendHelloWorld(core) {
        const { length, byteLength } = await core.append([Buffer.from('Hello'), Buffer.from('World')]);
        assert.deepEqual([length, byteLength], [2, 10]);
    },

    async readAndAppend(core) {
        assert.equal((await core.get(0)).toString(), 'Hello');
        assert.equal((await core.get(1)).toString(), 'World');
        await core.append(Buffer.from('first'));
        await core.append([Buffer.from('second'), Buffer.from('third')]);
        const { length, byteLength } = await core.append(largeBlock);
        assert.deepEqual([length, byteLength], [6, 12314]);
    },

    async appendFive(core) {
        assert.equal((await core.get(4)).toString(), 'third');
        assert((await core.get(5)).equals(largeBlock));
        for (let i = 0; i < 5; i++) await core.append(Buffer.from([i]));
        assert.deepEqual([core.length, core.byteLength], [11, 12319]);
    },

    async clear(core) {
        await core.clear(5);
        await core.clear(7, 9);
        await steps.checkCleared(core);
    },

    async checkCleared(core) {
        assert.deepEqual([core.length, core.byteLength], [11, 12319]);
        assert.equal(core.contiguousLength, 5);
        for (let i = 0; i < 11; i++) {
            const block = await core.get(i, { wait: false });
            assert.equal(block === null, [5, 7, 8].includes(i), `block ${i}`);
        }
    },
};

async function main(step, dir) {
    const core = step === 'appendHelloWorldToStoredCore'
        ? new Hypercore(dir)
        : new Hypercore(dir, testKeyPair.publicKey, { keyPair: testKeyPair });
    await core.ready();
    await steps[step](core);
    await core.close();
}

main(process.argv[2], process.argv[3]).catch((error) => {
    console.error(error);
    process.exit(1);
});
