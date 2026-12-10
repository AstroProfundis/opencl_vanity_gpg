#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define __INJECTS__
#ifdef __INJECTS__
#define CHUNK (0)
#define FILTER(h) (false)
#define FUTURE_MODE (0)
#endif

// Rarity statistics over the 40 hex digits of h, see src/utils/rarity.rs.
// They avoid indexing private arrays with data, which would spill to scratch memory.

// Number of digits equal to the digit `lag` places after them
inline uint equal_digits(const uint h[5], const uint lag) {
    uint count = 0;
    #pragma unroll
    for (uint i = 0; i < 5; i++) {
        // Line up every digit with the one `lag` places later
        uint next = h[i] << (4 * lag);
        if (i < 4) next |= h[i + 1] >> (32 - 4 * lag);
        uint t = h[i] ^ next;
        // Bit 0 of each nibble becomes the OR of the nibble
        t |= t >> 2;
        t |= t >> 1;
        uint zero = ~t & 0x11111111;
        // The last `lag` digits have no partner
        if (i == 4) zero &= 0x11111111 << (4 * lag);
        count += popcount(zero);
    }
    return count;
}

// Number of the last digits equal to the digit `lag` places before them, without a break.
// lag is at most 8. Almost every hash breaks off in h[4], so the loop rarely goes on.
inline uint tail_equal_digits(const uint h[5], const uint lag) {
    uint run = 0;
    #pragma unroll
    for (uint k = 0; k < 5; k++) {
        const uint i = 4 - k;
        // Line up every digit with the one `lag` places later, as in equal_digits
        uint next = 4 * lag < 32 ? h[i] << (4 * lag) : 0;
        if (i < 4) next |= h[i + 1] >> (32 - 4 * lag);
        uint t = h[i] ^ next;
        t |= t >> 2;
        t |= t >> 1;
        // Bit 0 of each nibble is set where the digits are equal, every other bit is set
        uint f = ~t | 0xEEEEEEEE;
        // The last `lag` digits have no partner: count them as equal, taken off below
        if (i == 4) f |= 4 * lag < 32 ? (1u << (4 * lag)) - 1 : 0xFFFFFFFF;
        // Trailing ones of f, 4 for each equal digit from the end of the word
        const uint equal = popcount(f & ~(f + 1)) / 4;
        run += equal;
        if (equal < 8) break;
    }
    return run - lag;
}

// Number of equal pairs among all digits: sum of C(count, 2) over the 16 values
inline uint coincidences(const uint h[5]) {
    // Bit planes: lo[k] holds bit k of the 32 digits of h[0..3], hi[k] of the 8 digits of h[4]
    uint lo[4], hi[4];
    #pragma unroll
    for (uint k = 0; k < 4; k++) {
        lo[k] = ((h[0] >> k) & 0x11111111)
              | (((h[1] >> k) & 0x11111111) << 1)
              | (((h[2] >> k) & 0x11111111) << 2)
              | (((h[3] >> k) & 0x11111111) << 3);
        hi[k] = (h[4] >> k) & 0x11111111;
    }
    // Digits whose low and high bit pairs equal each 2-bit value
    uint lo_01[4], lo_23[4], hi_01[4], hi_23[4];
    #pragma unroll
    for (uint v = 0; v < 4; v++) {
        lo_01[v] = ((v & 1) ? lo[0] : ~lo[0]) & ((v & 2) ? lo[1] : ~lo[1]);
        lo_23[v] = ((v & 1) ? lo[2] : ~lo[2]) & ((v & 2) ? lo[3] : ~lo[3]);
        hi_01[v] = ((v & 1) ? hi[0] : ~hi[0]) & ((v & 2) ? hi[1] : ~hi[1]) & 0x11111111;
        hi_23[v] = ((v & 1) ? hi[2] : ~hi[2]) & ((v & 2) ? hi[3] : ~hi[3]);
    }
    uint squares = 0;
    #pragma unroll
    for (uint v = 0; v < 16; v++) {
        uint c = popcount(lo_01[v & 3] & lo_23[v >> 2]) + popcount(hi_01[v & 3] & hi_23[v >> 2]);
        squares += c * c;
    }
    // sum C(c, 2) = (sum c^2 - sum c) / 2 with sum c = 40
    return (squares - 40) / 2;
}

// Dimension 0 walks the timestamps of one key, dimension 1 picks the key.
// Key data lives in __global since many keys can exceed the __constant size limit.
__kernel void vanity_sha1(__global const uint *hashdata, __global uint *result, const ulong iter, const uint max_time_range) {
    const uint key = get_global_id(1);
    uint data[CHUNK * 16];
    for (uint i = 0; i < CHUNK * 16; i++) data[i] = hashdata[key * CHUNK * 16 + i];
    uint nonce = data[1];

    uint thread_id = get_global_id(0);

    for (uint i = 0; i < iter; i++) {
        // Use a simple sequential approach that searches close to base time first
        // Each thread gets a small sequential offset
        uint offset = thread_id + i * get_global_size(0);

        // Avoid going too far (within max_time_range)
        if (max_time_range && offset > max_time_range) break;

        if (FUTURE_MODE) {
            // For future mode: increment timestamp within range
            data[1] = nonce + offset;
            // Check for overflow
            if (data[1] < nonce) break;
        } else {
            // For past mode: decrement timestamp within range
            data[1] = nonce - offset;
            // Check for underflow
            if (data[1] > nonce) break;
        }

        uint h[] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};

        #pragma unroll
        for (uint chunk = 0; chunk < CHUNK; chunk++) {
            uint w[80];
            for (int i = 0; i < 16; i++) w[i] = data[chunk * 16 + i];
            for (int i = 16; i < 80; i++) w[i] = ROTL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

            uint a = h[0];
            uint b = h[1];
            uint c = h[2];
            uint d = h[3];
            uint e = h[4];
            uint f;
            uint k;
            uint t;

            #pragma unroll
            for (int i = 0; i < 80; i++) {
                if (i < 20) {
                    f = d ^ (b & (c ^ d));
                    k = 0x5A827999;
                } else if (i < 40) {
                    f = b ^ c ^ d;
                    k = 0x6ED9EBA1;
                } else if (i < 60) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8F1BBCDC;
                } else {
                    f = b ^ c ^ d;
                    k = 0xCA62C1D6;
                }
                t = ROTL(a, 5) + f + e + k + w[i];
                e = d;
                d = c;
                c = ROTL(b, 30);
                b = a;
                a = t;
            }

            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
        }

        if (FILTER(h)) {
            result[key] = data[1];
            break;
        }
    }
}