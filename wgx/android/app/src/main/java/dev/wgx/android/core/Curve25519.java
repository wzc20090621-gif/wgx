package dev.wgx.android.core;

import java.util.Arrays;

/**
 * Pure-Java RFC 7748 Curve25519 scalar multiplication compatible with Android API 24+ and JVM tests.
 */
public final class Curve25519 {
    private static final int NUM_LIMBS_255BIT = 10;
    private static final int NUM_LIMBS_510BIT = 20;

    private final int[] A = new int[NUM_LIMBS_255BIT];
    private final int[] AA = new int[NUM_LIMBS_255BIT];
    private final int[] B = new int[NUM_LIMBS_255BIT];
    private final int[] BB = new int[NUM_LIMBS_255BIT];
    private final int[] C = new int[NUM_LIMBS_255BIT];
    private final int[] CB = new int[NUM_LIMBS_255BIT];
    private final int[] D = new int[NUM_LIMBS_255BIT];
    private final int[] DA = new int[NUM_LIMBS_255BIT];
    private final int[] E = new int[NUM_LIMBS_255BIT];
    private final long[] t1 = new long[NUM_LIMBS_510BIT];
    private final int[] t2 = new int[NUM_LIMBS_510BIT];
    private final int[] x1 = new int[NUM_LIMBS_255BIT];
    private final int[] x2 = new int[NUM_LIMBS_255BIT];
    private final int[] x3 = new int[NUM_LIMBS_255BIT];
    private final int[] z2 = new int[NUM_LIMBS_255BIT];
    private final int[] z3 = new int[NUM_LIMBS_255BIT];

    private Curve25519() {
    }

    private static void cswap(int select, final int[] x, final int[] y) {
        select = -select;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index) {
            final int dummy = select & (x[index] ^ y[index]);
            x[index] ^= dummy;
            y[index] ^= dummy;
        }
    }

    public static void eval(final byte[] result, final int offset, final byte[] privateKey, final byte[] publicKey) {
        final Curve25519 state = new Curve25519();
        try {
            Arrays.fill(state.x1, 0);
            if (publicKey != null) {
                for (int index = 0; index < 32; ++index) {
                    final int bit = (index * 8) % 26;
                    final int word = (index * 8) / 26;
                    final int value = publicKey[index] & 0xFF;
                    if (bit <= (26 - 8)) {
                        state.x1[word] |= value << bit;
                    } else {
                        state.x1[word] |= value << bit;
                        state.x1[word] &= 0x03FFFFFF;
                        state.x1[word + 1] |= value >> (26 - bit);
                    }
                }
                state.reduceQuick(state.x1);
                state.reduceQuick(state.x1);
            } else {
                state.x1[0] = 9;
            }

            Arrays.fill(state.x2, 0);
            state.x2[0] = 1;
            Arrays.fill(state.z2, 0);
            System.arraycopy(state.x1, 0, state.x3, 0, state.x1.length);
            Arrays.fill(state.z3, 0);
            state.z3[0] = 1;

            state.evalCurve(privateKey);
            state.recip(state.z3, state.z2);
            state.mul(state.x2, state.x2, state.z3);

            for (int index = 0; index < 32; ++index) {
                final int bit = (index * 8) % 26;
                final int word = (index * 8) / 26;
                if (bit <= (26 - 8)) {
                    result[offset + index] = (byte) (state.x2[word] >> bit);
                } else {
                    result[offset + index] = (byte) ((state.x2[word] >> bit) | (state.x2[word + 1] << (26 - bit)));
                }
            }
        } finally {
            state.destroy();
        }
    }

    private static void sub(final int[] result, final int[] x, final int[] y) {
        int borrow = 0;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index) {
            borrow = x[index] - y[index] - ((borrow >> 26) & 0x01);
            result[index] = borrow & 0x03FFFFFF;
        }
        borrow = result[0] - ((-((borrow >> 26) & 0x01)) & 19);
        result[0] = borrow & 0x03FFFFFF;
        for (int index = 1; index < NUM_LIMBS_255BIT; ++index) {
            borrow = result[index] - ((borrow >> 26) & 0x01);
            result[index] = borrow & 0x03FFFFFF;
        }
        result[NUM_LIMBS_255BIT - 1] &= 0x001FFFFF;
    }

    private void add(final int[] result, final int[] x, final int[] y) {
        int carry = x[0] + y[0];
        result[0] = carry & 0x03FFFFFF;
        for (int index = 1; index < NUM_LIMBS_255BIT; ++index) {
            carry = (carry >> 26) + x[index] + y[index];
            result[index] = carry & 0x03FFFFFF;
        }
        reduceQuick(result);
    }

    private void destroy() {
        Arrays.fill(x1, 0);
        Arrays.fill(x2, 0);
        Arrays.fill(x3, 0);
        Arrays.fill(z2, 0);
        Arrays.fill(z3, 0);
        Arrays.fill(A, 0);
        Arrays.fill(B, 0);
        Arrays.fill(C, 0);
        Arrays.fill(D, 0);
        Arrays.fill(E, 0);
        Arrays.fill(AA, 0);
        Arrays.fill(BB, 0);
        Arrays.fill(DA, 0);
        Arrays.fill(CB, 0);
        Arrays.fill(t1, 0L);
        Arrays.fill(t2, 0);
    }

    private void evalCurve(final byte[] s) {
        int sposn = 31;
        int sbit = 6;
        int svalue = s[sposn] | 0x40;
        int swap = 0;

        while (true) {
            final int select = (svalue >> sbit) & 0x01;
            swap ^= select;
            cswap(swap, x2, x3);
            cswap(swap, z2, z3);
            swap = select;

            add(A, x2, z2);
            square(AA, A);
            sub(B, x2, z2);
            square(BB, B);
            sub(E, AA, BB);
            add(C, x3, z3);
            sub(D, x3, z3);
            mul(DA, D, A);
            mul(CB, C, B);
            add(x3, DA, CB);
            square(x3, x3);
            sub(z3, DA, CB);
            square(z3, z3);
            mul(z3, z3, x1);
            mul(x2, AA, BB);
            mulA24(z2, E);
            add(z2, z2, AA);
            mul(z2, z2, E);

            if (sbit > 0) {
                --sbit;
            } else if (sposn == 0) {
                break;
            } else if (sposn == 1) {
                --sposn;
                svalue = s[sposn] & 0xF8;
                sbit = 7;
            } else {
                --sposn;
                svalue = s[sposn];
                sbit = 7;
            }
        }

        cswap(swap, x2, x3);
        cswap(swap, z2, z3);
    }

    private void mul(final int[] result, final int[] x, final int[] y) {
        long v = x[0];
        for (int i = 0; i < NUM_LIMBS_255BIT; ++i) {
            t1[i] = v * y[i];
        }
        for (int i = 1; i < NUM_LIMBS_255BIT; ++i) {
            v = x[i];
            for (int j = 0; j < (NUM_LIMBS_255BIT - 1); ++j) {
                t1[i + j] += v * y[j];
            }
            t1[i + NUM_LIMBS_255BIT - 1] = v * y[NUM_LIMBS_255BIT - 1];
        }

        v = t1[0];
        t2[0] = ((int) v) & 0x03FFFFFF;
        for (int i = 1; i < NUM_LIMBS_510BIT; ++i) {
            v = (v >> 26) + t1[i];
            t2[i] = ((int) v) & 0x03FFFFFF;
        }
        reduce(result, t2, NUM_LIMBS_255BIT);
    }

    private void mulA24(final int[] result, final int[] x) {
        final long a24 = 121665;
        long carry = 0;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index) {
            carry += a24 * x[index];
            t2[index] = ((int) carry) & 0x03FFFFFF;
            carry >>= 26;
        }
        t2[NUM_LIMBS_255BIT] = ((int) carry) & 0x03FFFFFF;
        reduce(result, t2, 1);
    }

    private void pow250(final int[] result, final int[] x) {
        square(A, x);
        for (int j = 0; j < 9; ++j)
            square(A, A);
        mul(result, A, x);
        for (int i = 0; i < 23; ++i) {
            for (int j = 0; j < 10; ++j)
                square(A, A);
            mul(result, result, A);
        }

        square(A, result);
        mul(result, result, A);
        for (int j = 0; j < 8; ++j) {
            square(A, A);
            mul(result, result, A);
        }
    }

    private void recip(final int[] result, final int[] x) {
        pow250(result, x);
        square(result, result);
        square(result, result);
        mul(result, result, x);
        square(result, result);
        square(result, result);
        mul(result, result, x);
        square(result, result);
        mul(result, result, x);
    }

    private void reduce(final int[] result, final int[] x, final int size) {
        int carry = 0;
        int limb = x[NUM_LIMBS_255BIT - 1] >> 21;
        x[NUM_LIMBS_255BIT - 1] &= 0x001FFFFF;
        for (int index = 0; index < size; ++index) {
            limb += x[NUM_LIMBS_255BIT + index] << 5;
            carry += (limb & 0x03FFFFFF) * 19 + x[index];
            x[index] = carry & 0x03FFFFFF;
            limb >>= 26;
            carry >>= 26;
        }
        if (size < NUM_LIMBS_255BIT) {
            for (int index = size; index < NUM_LIMBS_255BIT; ++index) {
                carry += x[index];
                x[index] = carry & 0x03FFFFFF;
                carry >>= 26;
            }
        }

        carry = (x[NUM_LIMBS_255BIT - 1] >> 21) * 19;
        x[NUM_LIMBS_255BIT - 1] &= 0x001FFFFF;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index) {
            carry += x[index];
            result[index] = carry & 0x03FFFFFF;
            carry >>= 26;
        }
        reduceQuick(result);
    }

    private void reduceQuick(final int[] x) {
        int carry = 19;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index) {
            carry += x[index];
            t2[index] = carry & 0x03FFFFFF;
            carry >>= 26;
        }
        final int mask = -((t2[NUM_LIMBS_255BIT - 1] >> 21) & 0x01);
        final int nmask = ~mask;
        t2[NUM_LIMBS_255BIT - 1] &= 0x001FFFFF;
        for (int index = 0; index < NUM_LIMBS_255BIT; ++index)
            x[index] = (x[index] & nmask) | (t2[index] & mask);
    }

    private void square(final int[] result, final int[] x) {
        mul(result, x, x);
    }
}
