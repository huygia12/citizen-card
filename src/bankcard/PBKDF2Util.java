package bankcard;

import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.framework.ISOException;
import javacard.framework.ISO7816;

import javacard.security.MessageDigest;

/**
 * PBKDF2Util (PBKDF2-HMAC-SHA1) compatible with JavaCard 2.2.2.
 *
 * - Implements HMAC-SHA1 manually using MessageDigest.ALG_SHA (SHA-1).
 * - Uses transient buffers to minimize EEPROM usage.
 * - WARNING: PBKDF2 is CPU-intensive; using large iteration counts on a smartcard
 *   will likely cause timeouts/resets. Prefer deriving the key off-card when possible.
 */
public class PBKDF2Util {

    private final MessageDigest md; // SHA-1
    private final short hLen = 20; // SHA-1 output length in bytes
    private final short blockSize = 64; // HMAC block size (bytes) for SHA-1

    // transient buffers
    private final byte[] keyBlock; // 64 bytes
    private final byte[] uBuf;     // 20 bytes
    private final byte[] tBuf;     // 20 bytes
    private final byte[] tmpBuf;   // used for salt||INT(i), size = max salt + 4
    private final byte[] intBlock; // 4 bytes

    public PBKDF2Util() {
        md = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);

        // Allocate transient buffers (CLEAR_ON_RESET)
        keyBlock = JCSystem.makeTransientByteArray(blockSize, JCSystem.CLEAR_ON_RESET);
        uBuf = JCSystem.makeTransientByteArray(hLen, JCSystem.CLEAR_ON_RESET);
        tBuf = JCSystem.makeTransientByteArray(hLen, JCSystem.CLEAR_ON_RESET);

        // tmpBuf should be large enough to hold salt + 4 (choose 80 as safe upper bound)
        tmpBuf = JCSystem.makeTransientByteArray((short) 80, JCSystem.CLEAR_ON_RESET);
        intBlock = JCSystem.makeTransientByteArray((short) 4, JCSystem.CLEAR_ON_RESET);
    }

    /**
     * Compute HMAC-SHA1: HMAC(key, data) -> out[outOff..outOff+20)
     * Uses keyBlock[] as working buffer. keyBlock will be left as (key ^ ipad).
     *
     * Preconditions:
     *  - key (password bytes) must already be expanded into keyBlock (0..63) before calling.
     */
    private void hmacSha1_compute(byte[] data, short dOff, short dLen, byte[] out, short outOff) {
        // keyBlock currently should contain key padded to blockSize (not xored).
        // We'll create ipad in-place: keyBlock[i] ^= 0x36
        for (short i = 0; i < blockSize; i++) {
            keyBlock[i] ^= (byte) 0x36;
        }

        // inner = SHA1((key ^ ipad) || data)
        md.reset();
        md.update(keyBlock, (short) 0, blockSize);
        if (dLen > 0) {
            md.update(data, dOff, dLen);
        }
        md.doFinal(uBuf, (short) 0, (short) 0, uBuf, (short) 0); // write inner to uBuf

        // convert keyBlock from (key ^ ipad) to (key ^ opad)
        // (key^opad) = (key^ipad) ^ (ipad ^ opad) ; ipad^opad = 0x36 ^ 0x5c = 0x6a
        for (short i = 0; i < blockSize; i++) {
            keyBlock[i] ^= (byte) 0x6A;
        }

        // outer = SHA1((key ^ opad) || inner)
        md.reset();
        md.update(keyBlock, (short) 0, blockSize);
        md.update(uBuf, (short) 0, hLen);
        md.doFinal(out, outOff, (short) 0, out, outOff); // result -> out[outOff..]

        // restore keyBlock back to (original key padded) for potential reuse:
        // currently keyBlock == (key ^ opad). To get original key, xor with opad, i.e. ^0x5c.
        // But easier: convert (key^opad) back to (key^ipad) by xor 0x6A, then xor 0x36 to get original.
        // Simpler approach: XOR with 0x6A to get back to (key^ipad), then XOR with 0x36 to get original key.
        // We'll transform back to original (unpadded key) so future calls can re-generate ipad/opad.
        for (short i = 0; i < blockSize; i++) {
            keyBlock[i] ^= (byte) 0x6A; // (key^opad) ^ 0x6A = (key^ipad)
        }
        for (short i = 0; i < blockSize; i++) {
            keyBlock[i] ^= (byte) 0x36; // (key^ipad) ^ 0x36 = key
        }
        // now keyBlock holds original padded key again
    }

    /**
     * Expand the raw key (password) into keyBlock buffer:
     * If keyLen > blockSize -> key = SHA1(key)
     * Then pad key with zeros up to blockSize.
     *
     * @param key   key buffer
     * @param kOff  offset
     * @param kLen  length
     */
    private void expandKeyToBlock(byte[] key, short kOff, short kLen) {
        // zero keyBlock
        Util.arrayFillNonAtomic(keyBlock, (short) 0, blockSize, (byte) 0x00);

        if (kLen > blockSize) {
            // key = SHA1(key)
            md.reset();
            md.update(key, kOff, kLen);
            md.doFinal(keyBlock, (short) 0, (short) 0, keyBlock, (short) 0); // write 20 bytes into keyBlock[0..19], rest zero
        } else {
            // copy key into keyBlock
            Util.arrayCopyNonAtomic(key, kOff, keyBlock, (short) 0, kLen);
            // rest already zero
        }
    }

    /**
     * PBKDF2-HMAC-SHA1 deriveKey
     *
     * @return number of output bytes written (oLen) or throws ISOException on invalid args
     */
    public short deriveKey(
            byte[] password, short pOff, short pLen,
            byte[] salt, short sOff, short sLen,
            short iterations,
            byte[] output, short oOff, short oLen) {

        if (password == null || salt == null || output == null) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        if (iterations < 1) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (oLen <= 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if ((short)(sLen + 4) > (short) tmpBuf.length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        // Number of blocks
        short l = (short) ((oLen + hLen - 1) / hLen);
        short r = (short) (oLen - (short) ((l - 1) * hLen));
        short outPos = oOff;

        // Prepare keyBlock from password
        expandKeyToBlock(password, pOff, pLen);

        // intBlock used for counter
        // tmpBuf will be salt || INT(i)
        for (short i = 1; i <= l; i++) {
            // INT(i) big-endian
            intBlock[0] = (byte) (i >> 24);
            intBlock[1] = (byte) (i >> 16);
            intBlock[2] = (byte) (i >> 8);
            intBlock[3] = (byte) i;

            // build salt||INT(i) into tmpBuf
            Util.arrayCopyNonAtomic(salt, sOff, tmpBuf, (short) 0, sLen);
            Util.arrayCopyNonAtomic(intBlock, (short) 0, tmpBuf, sLen, (short) 4);

            // U1 = HMAC(password, salt||INT(i))
            hmacSha1_compute(tmpBuf, (short) 0, (short) (sLen + 4), uBuf, (short) 0);

            // T = U1
            Util.arrayCopyNonAtomic(uBuf, (short) 0, tBuf, (short) 0, hLen);

            // U2..Uc
            for (short j = 2; j <= iterations; j++) {
                // compute Uj = HMAC(password, Uj-1)
                hmacSha1_compute(uBuf, (short) 0, hLen, uBuf, (short) 0);
                // T = T xor Uj
                for (short x = 0; x < hLen; x++) {
                    tBuf[x] ^= uBuf[x];
                }
            }

            // copy T to output (last block truncated to r)
            short copyLen = (i == l) ? r : hLen;
            Util.arrayCopyNonAtomic(tBuf, (short) 0, output, outPos, copyLen);
            outPos += copyLen;

            // clear uBuf for safety (transient but good hygiene)
            Util.arrayFillNonAtomic(uBuf, (short) 0, hLen, (byte) 0x00);
        }

        return oLen;
    }
}
