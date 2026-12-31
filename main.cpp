// vless-xhttp-cpp: C++ 原生 VLESS + XHTTP + VLESS Encryption 服务端核心
// 仅保留适合 Cloudflare CDN 的模式: stream-up (h2 主链接) + packet-up (h3 备用)
// 源站明文 HTTP/1.1 (Flexible + Origin Rules 回源), 不依赖 Xray。
// ML-KEM-768 使用 vendored mlkem-native (见 MLKEM-LICENSE), 其余密码学用 OpenSSL。
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <csignal>
#include <cerrno>
#include <fstream>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "mlkem/mlkem_native.h"

using Bytes = std::vector<uint8_t>;
static std::string to_str(const Bytes &b) { return std::string(b.begin(), b.end()); }
static Bytes rand_bytes(size_t n) {
    Bytes b(n);
    RAND_bytes(b.data(), static_cast<int>(n));
    return b;
}
extern "C" int randombytes(uint8_t *out, size_t outlen) {
    return RAND_bytes(out, static_cast<int>(outlen)) == 1 ? 0 : -1;
}

// ---------- base64url (raw, no padding) ----------
static std::string b64url_encode(const Bytes &in) {
    static const char *t =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    for (size_t i = 0; i < in.size(); i += 3) {
        int rem = static_cast<int>(in.size() - i);
        uint32_t v = in[i] << 16;
        if (rem > 1) v |= in[i + 1] << 8;
        if (rem > 2) v |= in[i + 2];
        out += t[(v >> 18) & 63];
        out += t[(v >> 12) & 63];
        if (rem > 1) out += t[(v >> 6) & 63];
        if (rem > 2) out += t[v & 63];
    }
    return out;
}
static bool b64url_decode(const std::string &in, Bytes &out) {
    std::string s = in;
    for (auto &c : s) {
        if (c == '-') c = '+';
        if (c == '_') c = '/';
    }
    while (s.size() % 4) s += '=';
    out.assign(s.size() * 3 / 4 + 3, 0);
    int n = EVP_DecodeBlock(out.data(),
                            reinterpret_cast<const uint8_t *>(s.data()),
                            static_cast<int>(s.size()));
    if (n < 0) return false;
    size_t pad = 0;
    for (size_t i = s.size(); i > 0 && s[i - 1] == '='; i--) pad++;
    out.resize(static_cast<size_t>(n) - pad);
    return true;
}

// ---------- BLAKE3 (derive_key + sum256, single-threaded) ----------
namespace blake3 {
static const uint32_t IV[8] = {0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                               0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19};
static const uint8_t MSG_PERM[16] = {2, 6, 3, 10, 7, 0, 4, 13,
                                     1, 11, 12, 5, 9, 14, 15, 8};
enum : uint32_t {
    CHUNK_START = 1 << 0, CHUNK_END = 1 << 1, PARENT = 1 << 2,
    ROOT = 1 << 3, KEYED = 1 << 4, DERIVE_CTX = 1 << 5, DERIVE_MAT = 1 << 6
};
static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void g(uint32_t s[16], int a, int b, int c, int d, uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx; s[d] = rotr(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];      s[b] = rotr(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my; s[d] = rotr(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];      s[b] = rotr(s[b] ^ s[c], 7);
}
static void round_fn(uint32_t s[16], const uint32_t m[16]) {
    g(s, 0, 4, 8, 12, m[0], m[1]);   g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]);  g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]);  g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]); g(s, 3, 4, 9, 14, m[14], m[15]);
}
static void permute(uint32_t m[16]) {
    uint32_t p[16];
    for (int i = 0; i < 16; i++) p[i] = m[MSG_PERM[i]];
    std::memcpy(m, p, sizeof(p));
}
struct Output {
    uint32_t cv[8];
    uint32_t block_words[16];
    uint64_t counter;
    uint32_t block_len, flags;
    void chaining_value(uint32_t out[8]) const {
        uint32_t s[16] = {cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                          IV[0], IV[1], IV[2], IV[3],
                          static_cast<uint32_t>(counter),
                          static_cast<uint32_t>(counter >> 32), block_len, flags};
        uint32_t m[16];
        std::memcpy(m, block_words, sizeof(m));
        for (int r = 0; r < 7; r++) {
            round_fn(s, m);
            if (r != 6) permute(m);
        }
        for (int i = 0; i < 8; i++) out[i] = s[i] ^ s[i + 8];
    }
    void root_bytes(uint8_t *out, size_t len) const {
        uint64_t ctr = 0;
        size_t done = 0;
        while (done < len) {
            uint32_t s[16] = {cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                              IV[0], IV[1], IV[2], IV[3],
                              static_cast<uint32_t>(ctr),
                              static_cast<uint32_t>(ctr >> 32), block_len,
                              flags | ROOT};
            uint32_t m[16];
            std::memcpy(m, block_words, sizeof(m));
            for (int r = 0; r < 7; r++) {
                round_fn(s, m);
                if (r != 6) permute(m);
            }
            uint8_t block[64];
            for (int i = 0; i < 8; i++) {
                uint32_t v = s[i] ^ s[i + 8];
                std::memcpy(block + i * 4, &v, 4);
                v = s[i + 8] ^ cv[i];
                std::memcpy(block + 32 + i * 4, &v, 4);
            }
            size_t take = std::min(len - done, size_t(64));
            std::memcpy(out + done, block, take);
            done += take;
            ctr++;
        }
    }
};
static Output chunk_output(const uint8_t *data, size_t len, const uint32_t key[8],
                           uint64_t chunk_counter, uint32_t flags) {
    uint32_t cv[8];
    std::memcpy(cv, key, sizeof(cv));
    size_t blocks = len == 0 ? 1 : (len + 63) / 64;
    Output out{};
    for (size_t i = 0; i < blocks; i++) {
        size_t off = i * 64;
        size_t blen = len == 0 ? 0 : std::min(len - off, size_t(64));
        uint8_t block[64] = {};
        if (blen) std::memcpy(block, data + off, blen);
        uint32_t words[16];
        std::memcpy(words, block, 64);
        uint32_t f = flags | (i == 0 ? CHUNK_START : 0) |
                     (i == blocks - 1 ? CHUNK_END : 0);
        out = Output{};
        std::memcpy(out.cv, cv, sizeof(cv));
        std::memcpy(out.block_words, words, sizeof(words));
        out.counter = chunk_counter;
        out.block_len = static_cast<uint32_t>(blen);
        out.flags = f;
        if (i != blocks - 1) out.chaining_value(cv);
    }
    return out;
}
static Output parent_output(const uint32_t left[8], const uint32_t right[8],
                            const uint32_t key[8], uint32_t flags) {
    Output out{};
    std::memcpy(out.cv, key, sizeof(out.cv));
    std::memcpy(out.block_words, left, 32);
    std::memcpy(out.block_words + 8, right, 32);
    out.counter = 0;
    out.block_len = 64;
    out.flags = flags | PARENT;
    return out;
}
static Output hash_output_range(const uint8_t *data, size_t len,
                                const uint32_t key[8], uint32_t flags,
                                uint64_t chunk_counter) {
    if (len <= 1024)
        return chunk_output(data, len, key, chunk_counter, flags);
    size_t chunks = (len + 1023) / 1024;
    size_t left_chunks = 1;
    while (left_chunks * 2 < chunks) left_chunks *= 2;
    size_t left_len = left_chunks * 1024;
    Output left = hash_output_range(data, left_len, key, flags, chunk_counter);
    Output right = hash_output_range(data + left_len, len - left_len, key, flags,
                                     chunk_counter + left_chunks);
    uint32_t left_cv[8], right_cv[8];
    left.chaining_value(left_cv);
    right.chaining_value(right_cv);
    return parent_output(left_cv, right_cv, key, flags);
}
static Output hash_output(const uint8_t *data, size_t len, const uint32_t key[8],
                          uint32_t flags) {
    return hash_output_range(data, len, key, flags, 0);
}
static Bytes derive_key(const std::string &ctx, const Bytes &material, size_t out_len) {
    Output ctx_out = hash_output(
        reinterpret_cast<const uint8_t *>(ctx.data()), ctx.size(), IV, DERIVE_CTX);
    uint8_t ctx_key[32];
    ctx_out.root_bytes(ctx_key, 32);
    uint32_t ctx_cv[8];
    std::memcpy(ctx_cv, ctx_key, 32);
    Output o = hash_output(material.data(), material.size(), ctx_cv, DERIVE_MAT);
    Bytes out(out_len);
    o.root_bytes(out.data(), out_len);
    return out;
}
static Bytes sum256(const Bytes &data) {
    Output o = hash_output(data.data(), data.size(), IV, 0);
    Bytes out(32);
    o.root_bytes(out.data(), 32);
    return out;
}
}  // namespace blake3

// ---------- AEAD (AES-256-GCM / ChaCha20-Poly1305) ----------
struct Aead {
    bool use_aes = true;
    Bytes key;              // 32
    uint8_t nonce[12] = {}; // counter, big-endian increment before use
    void init(const Bytes &ctx, const Bytes &united_key, bool aes) {
        use_aes = aes;
        key = blake3::derive_key(to_str(ctx), united_key, 32);
        std::memset(nonce, 0, sizeof(nonce));
    }
    Bytes next_nonce() {
        for (int i = 11; i >= 0; i--)
            if (++nonce[i] != 0) break;
        return Bytes(nonce, nonce + 12);
    }
    bool nonce_is_max() const {
        for (int i = 0; i < 12; i++)
            if (nonce[i] != 255) return false;
        return true;
    }
    // seal/open with explicit nonce (12B) or counter nonce when empty
    Bytes seal(const Bytes &pt, const Bytes &aad, Bytes nonce_in = {}) {
        Bytes n = nonce_in.empty() ? next_nonce() : nonce_in;
        const EVP_CIPHER *cipher =
            use_aes ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        Bytes out(pt.size() + 16);
        int len = 0;
        EVP_EncryptInit_ex(c, cipher, nullptr, nullptr, nullptr);
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr);
        EVP_EncryptInit_ex(c, nullptr, nullptr, key.data(), n.data());
        if (!aad.empty())
            EVP_EncryptUpdate(c, nullptr, &len, aad.data(),
                              static_cast<int>(aad.size()));
        EVP_EncryptUpdate(c, out.data(), &len, pt.data(),
                          static_cast<int>(pt.size()));
        int flen = 0;
        EVP_EncryptFinal_ex(c, out.data() + len, &flen);
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out.data() + pt.size());
        EVP_CIPHER_CTX_free(c);
        return out;
    }
    bool open(const Bytes &ct, const Bytes &aad, Bytes &pt, Bytes nonce_in = {}) {
        if (ct.size() < 16) return false;
        Bytes n = nonce_in.empty() ? next_nonce() : nonce_in;
        const EVP_CIPHER *cipher =
            use_aes ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        pt.assign(ct.size() - 16, 0);
        int len = 0;
        bool ok = EVP_DecryptInit_ex(c, cipher, nullptr, nullptr, nullptr) == 1;
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr);
        ok = ok && EVP_DecryptInit_ex(c, nullptr, nullptr, key.data(), n.data()) == 1;
        if (ok && !aad.empty())
            ok = EVP_DecryptUpdate(c, nullptr, &len, aad.data(),
                                   static_cast<int>(aad.size())) == 1;
        ok = ok && EVP_DecryptUpdate(c, pt.data(), &len, ct.data(),
                                     static_cast<int>(ct.size() - 16)) == 1;
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16,
                            const_cast<uint8_t *>(ct.data() + ct.size() - 16));
        int flen = 0;
        ok = ok && EVP_DecryptFinal_ex(c, pt.data() + len, &flen) == 1;
        EVP_CIPHER_CTX_free(c);
        return ok;
    }
};
static const Bytes MAX_NONCE(12, 255);

// AES-256-CTR stream for xor modes: key = BLAKE3-derive("VLESS", key)
struct CtrStream {
    Bytes key, iv;
    uint64_t counter = 0;
    Bytes keystream;
    size_t pos = 0;
    void init(const Bytes &k, const Bytes &iv_in) {
        key = blake3::derive_key("VLESS", k, 32);
        iv = iv_in;
        counter = 0;
        keystream.clear();
        pos = 0;
    }
    void xor_apply(uint8_t *data, size_t len) {
        for (size_t i = 0; i < len; i++) {
            if (pos >= keystream.size()) {
                Bytes block = iv;
                uint64_t c = counter++;
                for (int j = 0; j < 8; j++)
                    block[15 - j] = static_cast<uint8_t>(
                        block[15 - j] + ((c >> (8 * j)) & 255) +
                        (j > 0 && false ? 1 : 0));
                // proper 128-bit big-endian add of counter to iv
                block = iv;
                uint64_t carry = c;
                for (int j = 15; j >= 0 && carry; j--) {
                    uint64_t v = block[j] + (carry & 255);
                    block[j] = static_cast<uint8_t>(v);
                    carry = (carry >> 8) + (v >> 8);
                }
                keystream.assign(16, 0);
                EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                int l = 0;
                EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, key.data(),
                                   nullptr);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, keystream.data(), &l, block.data(), 16);
                EVP_CIPHER_CTX_free(ctx);
                pos = 0;
            }
            data[i] ^= keystream[pos++];
        }
    }
};

// ---------- X25519 ----------
static bool x25519(const Bytes &priv, const Bytes &peer_pub, Bytes &shared) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                  priv.data(), priv.size());
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                 peer_pub.data(), peer_pub.size());
    if (!pkey || !peer) return false;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    size_t len = 32;
    shared.assign(32, 0);
    bool ok = EVP_PKEY_derive_init(ctx) == 1 &&
              EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
              EVP_PKEY_derive(ctx, shared.data(), &len) == 1;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    return ok;
}
static bool x25519_pub(const Bytes &priv, Bytes &pub) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                  priv.data(), priv.size());
    if (!pkey) return false;
    size_t len = 32;
    pub.assign(32, 0);
    bool ok = EVP_PKEY_get_raw_public_key(pkey, pub.data(), &len) == 1;
    EVP_PKEY_free(pkey);
    return ok;
}

// ---------- byte queue (session uplink/downlink) ----------
struct ByteQueue {
    std::mutex mu;
    std::condition_variable cv;
    std::condition_variable cv_space;
    std::deque<uint8_t> buf;
    bool closed = false;
    static constexpr size_t kCap = 8 * 1024 * 1024;  // backpressure bound
    void push(const uint8_t *data, size_t len) {
        size_t off = 0;
        while (off < len) {
            {
                std::unique_lock<std::mutex> lk(mu);
                cv_space.wait(lk, [&] { return closed || buf.size() < kCap; });
                if (closed) return;
                size_t take = std::min(len - off, kCap - buf.size());
                buf.insert(buf.end(), data + off, data + off + take);
                off += take;
            }
            cv.notify_all();
        }
    }
    void push(const Bytes &b) { push(b.data(), b.size()); }
    void close() {
        {
            std::lock_guard<std::mutex> lk(mu);
            closed = true;
        }
        cv.notify_all();
        cv_space.notify_all();
    }
    // returns bytes read (0 = EOF/closed and empty)
    size_t read_some(uint8_t *out, size_t max_len, int timeout_ms = -1) {
        std::unique_lock<std::mutex> lk(mu);
        auto ready = [&] { return !buf.empty() || closed; };
        if (timeout_ms < 0) cv.wait(lk, ready);
        else if (!cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), ready))
            return 0;
        size_t n = std::min(max_len, buf.size());
        for (size_t i = 0; i < n; i++) {
            out[i] = buf.front();
            buf.pop_front();
        }
        lk.unlock();
        if (n) cv_space.notify_all();
        return n;
    }
    bool read_exact(uint8_t *out, size_t len) {
        size_t got = 0;
        while (got < len) {
            size_t n = read_some(out + got, len - got);
            if (n == 0) return false;
            got += n;
        }
        return true;
    }
    bool read_exact(Bytes &out, size_t len) {
        out.assign(len, 0);
        return read_exact(out.data(), len);
    }
    size_t size() {
        std::lock_guard<std::mutex> lk(mu);
        return buf.size();
    }
};

// ---------- config ----------
struct Config {
    int port = 8080;
    std::string host;                 // expected Host header (empty = any)
    std::string path = "/";           // base path, no trailing slash
    std::set<std::string> uuids;      // raw 16-byte uuids as strings
    // VLESS Encryption
    bool enc = false;
    int xor_mode = 0;                 // 0 native, 1 xorpub, 2 random
    int64_t seconds_from = 600, seconds_to = 0;
    std::vector<Bytes> nfs_skeys;     // 32B x25519 priv or 64B mlkem seed
    std::vector<Bytes> nfs_pkeys;     // 32B or 1184B
    std::vector<Bytes> hash32s;
    int relays_len = 0;
    bool allow_private = false;
};
static Config CFG;


static bool parse_long_safe(const std::string &s, long &out) {
    if (s.empty()) return false;
    errno = 0; char *end = nullptr;
    long v = std::strtol(s.c_str(), &end, 10);
    if (errno || !end || *end) {
        // allow trailing spaces
        while (end && (*end==' '||*end=='\t')) end++;
        if (errno || !end || *end) return false;
    }
    out = v; return true;
}
static bool parse_ll_safe(const std::string &s, long long &out) {
    long v; if (!parse_long_safe(s, v)) return false; out = v; return true;
}
static bool parse_decryption(const std::string &raw) {
    if (raw == "none" || raw.empty()) return true;
    std::vector<std::string> parts;
    std::string cur;
    for (char c : raw) {
        if (c == '.') { parts.push_back(cur); cur.clear(); }
        else cur += c;
    }
    parts.push_back(cur);
    if (parts.size() < 4 || parts[0] != "mlkem768x25519plus") return false;
    if (parts[1] == "native") CFG.xor_mode = 0;
    else if (parts[1] == "xorpub") CFG.xor_mode = 1;
    else if (parts[1] == "random") CFG.xor_mode = 2;
    else return false;
    std::string sec = parts[2];
    if (!sec.empty() && sec.back() == 's') sec.pop_back();
    size_t dash = sec.find('-');
    long long sf=0, st=0;
    if (!parse_ll_safe(sec.substr(0, dash), sf)) return false;
    if (dash != std::string::npos && !parse_ll_safe(sec.substr(dash + 1), st)) return false;
    CFG.seconds_from = sf; CFG.seconds_to = st;
    size_t i = 3;
    while (i < parts.size() && parts[i].size() < 20) i++;  // padding spec, ignored
    for (; i < parts.size(); i++) {
        Bytes key;
        if (!b64url_decode(parts[i], key)) return false;
        if (key.size() != 32 && key.size() != 64) return false;
        CFG.nfs_skeys.push_back(key);
    }
    if (CFG.nfs_skeys.empty()) return false;
    for (auto &k : CFG.nfs_skeys) {
        Bytes pub;
        if (k.size() == 32) {
            if (!x25519_pub(k, pub)) return false;
            CFG.relays_len += 64;
        } else {
            Bytes sk(2400);
            pub.assign(1184, 0);
            if (PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(pub.data(), sk.data(),
                                                          k.data()) != 0)
                return false;
            CFG.relays_len += 1088 + 32;
        }
        CFG.nfs_pkeys.push_back(pub);
        CFG.hash32s.push_back(blake3::sum256(pub));
    }
    CFG.relays_len -= 32;
    CFG.enc = true;
    return true;
}

// 0-RTT ticket sessions
struct TicketSession {
    Bytes pfs_key;
    std::set<Bytes> used_nfs;
    int64_t expire = 0;
};
static std::mutex g_ticket_mu;
static std::map<Bytes, TicketSession> g_tickets;

// ---------- encrypted stream over ByteQueues ----------
struct EncStream {
    ByteQueue *up = nullptr;    // client -> server (raw, possibly xor-wrapped)
    ByteQueue *down = nullptr;  // server -> client
    bool use_aes = true;
    Bytes united_key;
    Aead aead;       // server -> client
    Aead peer_aead;  // client -> server
    Bytes pre_write; // 0-RTT server random, prepended to first write
    // xor mode 2 wrapping of record headers
    bool xor_wrap = false;
    CtrStream ctr_out, ctr_in;
    int out_skip = 0, in_skip = 0;
    Bytes out_header, in_header;
    Bytes plain_buf;  // decrypted leftover
    size_t plain_pos = 0;

    bool raw_read_exact(Bytes &out, size_t len) {
        if (!up->read_exact(out, len)) return false;
        if (xor_wrap) {
            size_t p = 0;
            while (p < len) {
                if (in_skip > 0) {
                    size_t take = std::min<size_t>(in_skip, len - p);
                    in_skip -= static_cast<int>(take);
                    p += take;
                    continue;
                }
                size_t need = 5 - in_header.size();
                size_t avail = len - p;
                if (avail < need) {
                    ctr_in.xor_apply(out.data() + p, avail);
                    in_header.insert(in_header.end(), out.begin() + p, out.end());
                    p = len;
                    break;
                }
                ctr_in.xor_apply(out.data() + p, need);
                Bytes hdr = in_header;
                hdr.insert(hdr.end(), out.begin() + p, out.begin() + p + need);
                in_skip = (hdr[3] << 8) | hdr[4];
                in_header.clear();
                p += need;
            }
        }
        return true;
    }
    void raw_write(Bytes data) {
        if (xor_wrap) {
            size_t p = 0;
            while (p < data.size()) {
                if (out_skip > 0) {
                    size_t take = std::min<size_t>(out_skip, data.size() - p);
                    out_skip -= static_cast<int>(take);
                    p += take;
                    continue;
                }
                size_t need = 5 - out_header.size();
                size_t avail = data.size() - p;
                if (avail < need) {
                    out_header.insert(out_header.end(), data.begin() + p, data.end());
                    ctr_out.xor_apply(data.data() + p, avail);
                    break;
                }
                Bytes hdr = out_header;
                hdr.insert(hdr.end(), data.begin() + p, data.begin() + p + need);
                out_skip = (hdr[3] << 8) | hdr[4];
                out_header.clear();
                ctr_out.xor_apply(data.data() + p, need);
                p += need;
            }
        }
        down->push(data);
    }
    // record layer: [23,3,3,len16][AEAD ciphertext+tag], aad = header
    bool write_plain(const uint8_t *data, size_t len) {
        size_t off = 0;
        while (off < len) {
            size_t chunk = std::min(len - off, size_t(8192));
            Bytes header = {23, 3, 3, static_cast<uint8_t>((chunk + 16) >> 8),
                            static_cast<uint8_t>(chunk + 16)};
            bool maxed = aead.nonce_is_max();
            Bytes ct = aead.seal(Bytes(data + off, data + off + chunk), header);
            Bytes rec = header;
            rec.insert(rec.end(), ct.begin(), ct.end());
            if (maxed) aead.init(rec, united_key, use_aes);
            if (!pre_write.empty()) {
                Bytes full = pre_write;
                full.insert(full.end(), rec.begin(), rec.end());
                pre_write.clear();
                raw_write(full);
            } else {
                raw_write(rec);
            }
            off += chunk;
        }
        return true;
    }
    bool write_plain(const Bytes &b) { return write_plain(b.data(), b.size()); }
    size_t read_plain(uint8_t *out, size_t max_len) {
        if (plain_pos < plain_buf.size()) {
            size_t n = std::min(max_len, plain_buf.size() - plain_pos);
            std::memcpy(out, plain_buf.data() + plain_pos, n);
            plain_pos += n;
            if (plain_pos == plain_buf.size()) { plain_buf.clear(); plain_pos = 0; }
            return n;
        }
        Bytes header;
        if (!raw_read_exact(header, 5)) return 0;
        int l = (header[3] << 8) | header[4];
        if (header[0] != 23 || header[1] != 3 || header[2] != 3 || l < 17 ||
            l > 16640)
            return 0;
        Bytes ct;
        if (!raw_read_exact(ct, l)) return 0;
        Bytes pt;
        bool maxed = peer_aead.nonce_is_max();
        Bytes rec = header;
        rec.insert(rec.end(), ct.begin(), ct.end());
        if (!peer_aead.open(ct, header, pt)) return 0;
        if (maxed) peer_aead.init(rec, united_key, use_aes);
        size_t n = std::min(max_len, pt.size());
        std::memcpy(out, pt.data(), n);
        if (n < pt.size()) {
            plain_buf.assign(pt.begin() + n, pt.end());
            plain_pos = 0;
        }
        return n;
    }
    bool read_plain_exact(uint8_t *out, size_t len) {
        size_t got = 0;
        while (got < len) {
            size_t n = read_plain(out + got, len - got);
            if (n == 0) return false;
            got += n;
        }
        return true;
    }
};

// VLESS Encryption server handshake (1-RTT + 0-RTT ticket)
static bool enc_handshake(EncStream &s) {
    auto dbg = [](const char *m) {
        if (std::getenv("VXCF_DEBUG")) std::fprintf(stderr, "[hs] %s\n", m);
    };
    Bytes iv_relays;
    if (!s.up->read_exact(iv_relays, 16 + CFG.relays_len)) return false;
    Bytes iv(iv_relays.begin(), iv_relays.begin() + 16);
    Bytes relays(iv_relays.begin() + 16, iv_relays.end());
    Bytes nfs_key;
    std::unique_ptr<CtrStream> last_ctr;
    size_t off = 0;
    for (size_t j = 0; j < CFG.nfs_skeys.size(); j++) {
        if (last_ctr) last_ctr->xor_apply(relays.data() + off, 32);
        bool is_mlkem = CFG.nfs_skeys[j].size() == 64;
        size_t index = is_mlkem ? 1088 : 32;
        if (CFG.xor_mode > 0) {
            CtrStream ctr;
            ctr.init(CFG.nfs_pkeys[j], iv);
            ctr.xor_apply(relays.data() + off, index);
        }
        if (!is_mlkem) {
            Bytes peer_pub(relays.begin() + off, relays.begin() + off + 32);
            if (peer_pub[31] > 127) return false;
            if (!x25519(CFG.nfs_skeys[j], peer_pub, nfs_key)) return false;
        } else {
            Bytes sk(2400), pub(1184);
            if (PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(
                    pub.data(), sk.data(), CFG.nfs_skeys[j].data()) != 0)
                return false;
            nfs_key.assign(32, 0);
            if (PQCP_MLKEM_NATIVE_MLKEM768_dec(nfs_key.data(), relays.data() + off,
                                               sk.data()) != 0)
                return false;
        }
        if (j == CFG.nfs_skeys.size() - 1) break;
        off += index;
        last_ctr = std::make_unique<CtrStream>();
        last_ctr->init(nfs_key, iv);
        last_ctr->xor_apply(relays.data() + off, 32);
        if (std::memcmp(relays.data() + off, CFG.hash32s[j + 1].data(), 32) != 0)
            return false;
        off += 32;
    }
    s.use_aes = true;
    Aead nfs_aead;
    nfs_aead.init(iv, nfs_key, true);
    Bytes enc_len;
    if (!s.up->read_exact(enc_len, 18)) return false;
    Bytes dec_len;
    if (!nfs_aead.open(enc_len, {}, dec_len)) {
        s.use_aes = false;
        nfs_aead.init(iv, nfs_key, false);
        if (!nfs_aead.open(enc_len, {}, dec_len)) return false;
    }
    int length = (dec_len[0] << 8) | dec_len[1];

    if (length == 32) {  // 0-RTT
        if (CFG.seconds_from == 0 && CFG.seconds_to == 0) return false;
        Bytes enc_ticket;
        if (!s.up->read_exact(enc_ticket, 32)) return false;
        Bytes ticket;
        if (!nfs_aead.open(enc_ticket, {}, ticket)) return false;
        Bytes pfs_key;
        {
            std::lock_guard<std::mutex> lk(g_ticket_mu);
            auto it = g_tickets.find(ticket);
            int64_t now = std::time(nullptr);
            if (it == g_tickets.end() || it->second.expire < now) {
                // noise to make client re-handshake
                Bytes noise = rand_bytes(1279 + (rand_bytes(1)[0] % 1000));
                noise[0] = 0;
                s.down->push(noise);
                return false;
            }
            if (it->second.used_nfs.count(nfs_key)) return false;  // replay
            it->second.used_nfs.insert(nfs_key);
            pfs_key = it->second.pfs_key;
        }
        s.united_key = pfs_key;
        s.united_key.insert(s.united_key.end(), nfs_key.begin(), nfs_key.end());
        s.pre_write = rand_bytes(16);
        s.aead.init(s.pre_write, s.united_key, s.use_aes);
        s.peer_aead.init(enc_ticket, s.united_key, s.use_aes);
        if (CFG.xor_mode == 2) {
            s.xor_wrap = true;
            s.ctr_out.init(s.united_key, s.pre_write);
            s.ctr_in.init(s.united_key, iv);
            s.out_skip = 16;
            s.in_skip = 0;
        }
        return true;
    }

    dbg("got length");
    if (length < 1184 + 32 + 16) { dbg("too short"); return false; }
    Bytes enc_pfs;
    if (!s.up->read_exact(enc_pfs, length)) return false;
    Bytes pfs_pub;
    if (!nfs_aead.open(enc_pfs, {}, pfs_pub)) { dbg("open pfs fail"); return false; }
    dbg("pfs ok");
    // encapsulate to client's ML-KEM key + X25519 ECDH
    Bytes mlkem_ct(1088), mlkem_ss(32);
    Bytes coins = rand_bytes(32);
    if (PQCP_MLKEM_NATIVE_MLKEM768_enc_derand(mlkem_ct.data(), mlkem_ss.data(),
                                              pfs_pub.data(), coins.data()) != 0)
        return false;
    Bytes peer_x(pfs_pub.begin() + 1184, pfs_pub.begin() + 1184 + 32);
    Bytes my_priv = rand_bytes(32), my_pub, x_ss;
    if (!x25519_pub(my_priv, my_pub) || !x25519(my_priv, peer_x, x_ss))
        return false;
    Bytes pfs_key = mlkem_ss;
    pfs_key.insert(pfs_key.end(), x_ss.begin(), x_ss.end());
    Bytes pfs_public = mlkem_ct;
    pfs_public.insert(pfs_public.end(), my_pub.begin(), my_pub.end());
    s.united_key = pfs_key;
    s.united_key.insert(s.united_key.end(), nfs_key.begin(), nfs_key.end());
    s.aead.init(pfs_public, s.united_key, s.use_aes);
    s.peer_aead.init(Bytes(pfs_pub.begin(), pfs_pub.begin() + 1184 + 32),
                     s.united_key, s.use_aes);

    Bytes ticket = rand_bytes(16);
    int64_t seconds;
    if (CFG.seconds_to == 0)
        seconds = CFG.seconds_from * (50 + rand_bytes(1)[0] % 51) / 100;
    else
        seconds = CFG.seconds_from +
                  rand_bytes(2)[0] % (CFG.seconds_to - CFG.seconds_from + 1);
    ticket[0] = static_cast<uint8_t>(seconds >> 8);
    ticket[1] = static_cast<uint8_t>(seconds);
    if (seconds > 0) {
        std::lock_guard<std::mutex> lk(g_ticket_mu);
        int64_t now = std::time(nullptr);
        // opportunistic cleanup
        for (auto it = g_tickets.begin(); it != g_tickets.end();)
            if (it->second.expire < now) it = g_tickets.erase(it);
            else ++it;
        TicketSession ts;
        ts.pfs_key = pfs_key;
        ts.expire = now + std::max(CFG.seconds_from, CFG.seconds_to) + 120;
        if (g_tickets.size() < 8192) g_tickets[ticket] = ts;
    }
    // server hello: nfs-sealed pfs_public || aead-sealed ticket || padding
    int pad_len = 111 + (rand_bytes(2)[0] % 1000);
    Bytes hello;
    Bytes part1 = nfs_aead.seal(pfs_public, {}, MAX_NONCE);
    hello.insert(hello.end(), part1.begin(), part1.end());
    Bytes part2 = s.aead.seal(ticket, {});
    hello.insert(hello.end(), part2.begin(), part2.end());
    Bytes pad_plain_len = {static_cast<uint8_t>((pad_len - 18) >> 8),
                           static_cast<uint8_t>(pad_len - 18)};
    Bytes part3 = s.aead.seal(pad_plain_len, {});
    hello.insert(hello.end(), part3.begin(), part3.end());
    Bytes pad_body(pad_len - 18 - 16, 0);
    Bytes part4 = s.aead.seal(pad_body, {});
    hello.insert(hello.end(), part4.begin(), part4.end());
    s.down->push(hello);
    dbg("hello sent");

    // client padding
    Bytes enc_len2;
    if (!s.up->read_exact(enc_len2, 18)) return false;
    Bytes dec_len2;
    if (!nfs_aead.open(enc_len2, {}, dec_len2)) { dbg("open client pad len fail"); return false; }
    int pad2 = (dec_len2[0] << 8) | dec_len2[1];
    Bytes enc_pad;
    if (!s.up->read_exact(enc_pad, pad2)) return false;
    Bytes dec_pad;
    if (!nfs_aead.open(enc_pad, {}, dec_pad)) { dbg("open client pad fail"); return false; }
    dbg("handshake ok");

    if (CFG.xor_mode == 2) {
        s.xor_wrap = true;
        s.ctr_out.init(s.united_key, ticket);
        s.ctr_in.init(s.united_key, iv);
        s.out_skip = 0;
        s.in_skip = 0;
    }
    return true;
}

// ---------- plain stream adapter (decryption=none) ----------
struct PlainStream {
    ByteQueue *up, *down;
    bool write_plain(const uint8_t *d, size_t n) { down->push(d, n); return true; }
    bool write_plain(const Bytes &b) { down->push(b); return true; }
    size_t read_plain(uint8_t *out, size_t n) { return up->read_some(out, n); }
    bool read_plain_exact(uint8_t *out, size_t n) { return up->read_exact(out, n); }
};

static bool is_private_ip(const sockaddr *sa) {
    if (CFG.allow_private) return false;
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in *>(sa)->sin_addr.s_addr);
        uint8_t a = ip >> 24, b = (ip >> 16) & 255;
        return a == 10 || a == 127 || a == 0 ||
               (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ||
               (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127) ||
               a >= 224;
    }
    if (sa->sa_family == AF_INET6) {
        const uint8_t *p =
            reinterpret_cast<const sockaddr_in6 *>(sa)->sin6_addr.s6_addr;
        bool loop = true;
        for (int i = 0; i < 15; i++) if (p[i]) loop = false;
        return (loop && p[15] == 1) || p[0] == 0xfe || (p[0] & 0xfe) == 0xfc ||
               p[0] == 0xff;
    }
    return true;
}
static int dial_tcp(const std::string &host, int port) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (auto *ai = res; ai; ai = ai->ai_next) {
        if (is_private_ip(ai->ai_addr)) continue;
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        timeval tv{10, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd >= 0) {
        timeval tv{0, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return fd;
}
static bool send_all(int fd, const uint8_t *d, size_t n) {
    while (n) {
        ssize_t w = send(fd, d, n, MSG_NOSIGNAL);
        if (w <= 0) return false;
        d += w;
        n -= w;
    }
    return true;
}

struct Session;
static void session_set_target(Session &s, int fd);
static void session_touch(Session &s);
template <typename Stream>
static void run_vless(Stream &s, ByteQueue &down_q, Session &session) {
    uint8_t ver = 0;
    if (!s.read_plain_exact(&ver, 1) || ver != 0) return;
    Bytes uuid(16);
    if (!s.read_plain_exact(uuid.data(), 16)) return;
    if (!CFG.uuids.count(to_str(uuid))) return;
    uint8_t addon_len = 0;
    if (!s.read_plain_exact(&addon_len, 1)) return;
    if (addon_len) {
        Bytes addons(addon_len);
        if (!s.read_plain_exact(addons.data(), addon_len)) return;
    }
    uint8_t cmd = 0;
    if (!s.read_plain_exact(&cmd, 1)) return;
    if (cmd != 1 && cmd != 2) return;  // TCP / UDP only, no mux
    uint8_t port_b[2];
    if (!s.read_plain_exact(port_b, 2)) return;
    int port = (port_b[0] << 8) | port_b[1];
    uint8_t atype = 0;
    if (!s.read_plain_exact(&atype, 1)) return;
    std::string host;
    if (atype == 1) {
        uint8_t ip[4];
        if (!s.read_plain_exact(ip, 4)) return;
        char buf[64];
        inet_ntop(AF_INET, ip, buf, sizeof(buf));
        host = buf;
    } else if (atype == 2) {
        uint8_t len = 0;
        if (!s.read_plain_exact(&len, 1)) return;
        Bytes d(len);
        if (!s.read_plain_exact(d.data(), len)) return;
        host = to_str(d);
    } else if (atype == 3) {
        uint8_t ip[16];
        if (!s.read_plain_exact(ip, 16)) return;
        char buf[128];
        inet_ntop(AF_INET6, ip, buf, sizeof(buf));
        host = buf;
    } else return;

    Bytes resp = {0, 0};  // version + no addons
    if (cmd == 1) {
        int fd = dial_tcp(host, port);
        if (fd < 0) return;
        session_set_target(session, fd);
        s.write_plain(resp);
        std::thread up_thread([&] {
            uint8_t buf[32768];
            while (true) {
                size_t n = s.read_plain(buf, sizeof(buf));
                if (n == 0) break;
                session_touch(session);
                if (!send_all(fd, buf, n)) break;
            }
            shutdown(fd, SHUT_WR);
        });
        uint8_t buf[32768];
        while (true) {
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            session_touch(session);
            if (!s.write_plain(buf, n)) break;
        }
        shutdown(fd, SHUT_RDWR);
        close(fd);
        down_q.close();
        up_thread.join();
    } else {
        // UDP: length-prefixed packets
        addrinfo hints{}, *res = nullptr;
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_family = AF_UNSPEC;
        if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0)
            return;
        int fd = -1;
        sockaddr_storage target{};
        socklen_t tlen = 0;
        for (auto *ai = res; ai; ai = ai->ai_next) {
            if (is_private_ip(ai->ai_addr)) continue;
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd >= 0) {
                std::memcpy(&target, ai->ai_addr, ai->ai_addrlen);
                tlen = ai->ai_addrlen;
                break;
            }
        }
        freeaddrinfo(res);
        if (fd < 0) return;
        s.write_plain(resp);
        std::atomic<bool> alive{true};
        std::thread down_thread([&] {
            uint8_t buf[65536];
            timeval tv{60, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            while (alive) {
                ssize_t n = recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                Bytes pkt = {static_cast<uint8_t>(n >> 8),
                             static_cast<uint8_t>(n)};
                pkt.insert(pkt.end(), buf, buf + n);
                if (!s.write_plain(pkt)) break;
            }
            down_q.close();
        });
        while (true) {
            uint8_t len_b[2];
            if (!s.read_plain_exact(len_b, 2)) break;
            int plen = (len_b[0] << 8) | len_b[1];
            Bytes pkt(plen);
            if (plen && !s.read_plain_exact(pkt.data(), plen)) break;
            sendto(fd, pkt.data(), pkt.size(), 0,
                   reinterpret_cast<sockaddr *>(&target), tlen);
        }
        alive = false;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        down_q.close();
        down_thread.join();
    }
}

// ---------- XHTTP sessions (stream-up + packet-up only) ----------
struct Session {
    ByteQueue up, down;
    std::atomic<bool> get_bound{false};
    std::atomic<bool> stream_post_bound{false};
    std::mutex mu;
    std::map<uint64_t, Bytes> reorder;
    size_t reorder_bytes = 0;
    uint64_t next_seq = 0;
    std::atomic<int64_t> last_activity{std::time(nullptr)};
    std::atomic<int> target_fd{-1};
    std::chrono::steady_clock::time_point created =
        std::chrono::steady_clock::now();
    void push_packet(uint64_t seq, const Bytes &payload) {
        std::lock_guard<std::mutex> lk(mu);
        if (seq < next_seq) return;
        if (seq > next_seq + 1024) return;
        if (reorder.count(seq)) return;
        if (reorder.size() > 1024 ||
            reorder_bytes + payload.size() > 32 * 1024 * 1024)
            return;  // bound buffered posts (packet-up OOM guard)
        reorder_bytes += payload.size();
        reorder[seq] = payload;
        while (reorder.count(next_seq)) {
            reorder_bytes -= reorder[next_seq].size();
            up.push(reorder[next_seq]);
            reorder.erase(next_seq);
            next_seq++;
        }
        last_activity = std::time(nullptr);
    }
};
static void session_set_target(Session &s, int fd) { s.target_fd = fd; }
static void session_touch(Session &s) { s.last_activity = std::time(nullptr); }
static std::mutex g_sessions_mu;
static std::map<std::string, std::shared_ptr<Session>> g_sessions;

static std::shared_ptr<Session> upsert_session(const std::string &id) {
    std::lock_guard<std::mutex> lk(g_sessions_mu);
    auto it = g_sessions.find(id);
    if (it != g_sessions.end()) return it->second;
    if (g_sessions.size() >= 4096) return nullptr;
    auto s = std::make_shared<Session>();
    g_sessions[id] = s;
    std::thread([s, id] {
        if (CFG.enc) {
            EncStream es;
            es.up = &s->up;
            es.down = &s->down;
            if (enc_handshake(es)) run_vless(es, s->down, *s);
        } else {
            PlainStream ps{&s->up, &s->down};
            run_vless(ps, s->down, *s);
        }
        s->up.close();
        s->down.close();
        std::lock_guard<std::mutex> lk2(g_sessions_mu);
        g_sessions.erase(id);
    }).detach();
    // reap sessions whose GET never arrives
    std::thread([s, id] {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        if (!s->get_bound) {
            s->up.close();
            s->down.close();
            std::lock_guard<std::mutex> lk2(g_sessions_mu);
            g_sessions.erase(id);
        }
    }).detach();
    return s;
}

// ---------- HTTP/1.1 origin server ----------
struct HttpRequest {
    std::string method, target, path, query;
    std::map<std::string, std::string> headers;  // lower-case keys
    std::string leftover;                        // body bytes already read
    std::string next;                            // pipelined next request bytes
};
static std::string lower(std::string s) {
    for (auto &c : s) c = std::tolower(static_cast<unsigned char>(c));
    return s;
}
static bool read_http_head(int fd, HttpRequest &req, std::string initial = "") {
    std::string data = initial;
    char buf[8192];
    while (data.find("\r\n\r\n") == std::string::npos) {
        if (data.size() > 65536) return false;
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        data.append(buf, n);
    }
    size_t head_end = data.find("\r\n\r\n");
    req.leftover = data.substr(head_end + 4);
    std::string head = data.substr(0, head_end);
    size_t line_end = head.find("\r\n");
    std::string line = head.substr(0, line_end);
    size_t sp1 = line.find(' '), sp2 = line.rfind(' ');
    if (sp1 == std::string::npos || sp2 == sp1) return false;
    req.method = line.substr(0, sp1);
    req.target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    size_t q = req.target.find('?');
    req.path = req.target.substr(0, q);
    req.query = q == std::string::npos ? "" : req.target.substr(q + 1);
    size_t pos = line_end + 2;
    while (pos < head.size()) {
        size_t e = head.find("\r\n", pos);
        std::string h = head.substr(pos, e == std::string::npos ? e : e - pos);
        size_t colon = h.find(':');
        if (colon != std::string::npos) {
            std::string v = h.substr(colon + 1);
            size_t b = v.find_first_not_of(" \t");
            req.headers[lower(h.substr(0, colon))] =
                b == std::string::npos ? "" : v.substr(b);
        }
        if (e == std::string::npos) break;
        pos = e + 2;
    }
    return true;
}
static void http_reply(int fd, int code, const std::string &extra = "",
                       bool chunked = false, bool keep_alive = false) {
    std::string pad(100 + rand_bytes(2)[0] % 900, 'X');
    std::string resp = "HTTP/1.1 " + std::to_string(code) +
                       (code == 200 ? " OK" : " Error") +
                       "\r\nX-Padding: " + pad +
                       "\r\nAccess-Control-Allow-Origin: *"
                       "\r\nX-Accel-Buffering: no"
                       "\r\nCache-Control: no-store\r\n" +
                       extra +
                       (chunked ? "Transfer-Encoding: chunked\r\n" : "") +
                       (keep_alive ? "Connection: keep-alive\r\n\r\n"
                                   : "Connection: close\r\n\r\n");
    send_all(fd, reinterpret_cast<const uint8_t *>(resp.data()), resp.size());
}
static bool valid_padding(const HttpRequest &req) {
    std::string pad;
    auto it = req.headers.find("referer");
    if (it != req.headers.end()) {
        size_t p = it->second.find("x_padding=");
        if (p != std::string::npos) {
            pad = it->second.substr(p + 10);
            size_t amp = pad.find('&');
            if (amp != std::string::npos) pad = pad.substr(0, amp);
        }
    }
    if (pad.empty()) {
        size_t p = req.query.find("x_padding=");
        if (p != std::string::npos) {
            pad = req.query.substr(p + 10);
            size_t amp = pad.find('&');
            if (amp != std::string::npos) pad = pad.substr(0, amp);
        }
    }
    return pad.size() >= 100 && pad.size() <= 1000;
}
// stream request body (chunked or content-length) into queue; false on error
static bool stream_body_to_queue(int fd, HttpRequest &req, ByteQueue &q) {
    std::string buf = req.leftover;
    auto fill = [&]() -> bool {
        char tmp[32768];
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) return false;
        buf.append(tmp, n);
        return true;
    };
    auto it = req.headers.find("transfer-encoding");
    if (it != req.headers.end() &&
        lower(it->second).find("chunked") != std::string::npos) {
        while (true) {
            size_t eol = buf.find("\r\n");
            while (eol == std::string::npos) {
                if (buf.size() > 8192) return false;
                if (!fill()) return false;
                eol = buf.find("\r\n");
            }
            if (eol > 8192) return false;
            long chunk = std::strtol(buf.substr(0, eol).c_str(), nullptr, 16);
            buf.erase(0, eol + 2);
            if (chunk == 0) return true;
            if (chunk < 0 || chunk > 16 * 1024 * 1024) return false;
            size_t need = static_cast<size_t>(chunk) + 2;
            while (buf.size() < need)
                if (!fill()) return false;
            q.push(reinterpret_cast<const uint8_t *>(buf.data()), chunk);
            buf.erase(0, need);
        }
    }
    auto cl = req.headers.find("content-length");
    if (cl != req.headers.end()) {
        long remain; if (!parse_long_safe(cl->second, remain) || remain < 0) return false;
        while (remain > 0) {
            if (buf.empty() && !fill()) return false;
            size_t take = std::min<size_t>(remain, buf.size());
            q.push(reinterpret_cast<const uint8_t *>(buf.data()), take);
            buf.erase(0, take);
            remain -= take;
        }
        return true;
    }
    // no length: read until close
    if (!buf.empty())
        q.push(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
    char tmp[32768];
    ssize_t n;
    while ((n = recv(fd, tmp, sizeof(tmp), 0)) > 0)
        q.push(reinterpret_cast<const uint8_t *>(tmp), n);
    return true;
}
static bool read_body_exact(int fd, HttpRequest &req, Bytes &out, size_t max_len) {
    out.clear();
    auto cl = req.headers.find("content-length");
    if (cl != req.headers.end()) {
        long len; if (!parse_long_safe(cl->second, len)) return false;
        if (len < 0 || static_cast<size_t>(len) > max_len) return false;
        out.assign(req.leftover.begin(),
                   req.leftover.begin() +
                       std::min<size_t>(len, req.leftover.size()));
        if (req.leftover.size() > static_cast<size_t>(len))
            req.next = req.leftover.substr(len);
        while (out.size() < static_cast<size_t>(len)) {
            uint8_t tmp[32768];
            ssize_t n = recv(fd, tmp, std::min(sizeof(tmp), len - out.size()), 0);
            if (n <= 0) return false;
            out.insert(out.end(), tmp, tmp + n);
        }
        return true;
    }
    // chunked: read directly (no helper thread; detach would UAF on overflow)
    {
        std::string buf = req.leftover;
        auto fill = [&]() -> bool {
            char tmp[32768];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return false;
            buf.append(tmp, n);
            return true;
        };
        while (true) {
            size_t eol = buf.find("\r\n");
            while (eol == std::string::npos) {
                if (buf.size() > 8192) return false;
                if (!fill()) return false;
                eol = buf.find("\r\n");
            }
            if (eol > 8192) return false;
            errno = 0; char *end = nullptr;
            long chunk = std::strtol(buf.substr(0, eol).c_str(), &end, 16);
            if (errno || end == buf.c_str()) return false;
            buf.erase(0, eol + 2);
            if (chunk == 0) {
                // consume trailers until empty line if present (best effort, non-blocking data only)
                req.next = buf;
                return true;
            }
            if (chunk < 0 || static_cast<size_t>(chunk) > max_len ||
                out.size() + static_cast<size_t>(chunk) > max_len) return false;
            size_t need = static_cast<size_t>(chunk) + 2;
            while (buf.size() < need)
                if (!fill()) return false;
            out.insert(out.end(), buf.begin(), buf.begin() + chunk);
            buf.erase(0, need);
        }
    }
}

static void handle_conn(int fd) {
    timeval tv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string initial;
    while (true) {
    HttpRequest req;
    if (!read_http_head(fd, req, initial)) { close(fd); return; }
    initial.clear();
    // host + path validation
    if (!CFG.host.empty()) {
        std::string host = req.headers.count("host") ? req.headers["host"] : "";
        size_t colon = host.rfind(':');
        if (colon != std::string::npos) host = host.substr(0, colon);
        if (lower(host) != lower(CFG.host)) {
            http_reply(fd, 404);
            close(fd);
            return;
        }
    }
    std::string prefix = CFG.path + "/";
    if (req.path.rfind(prefix, 0) != 0) {
        http_reply(fd, 404);
        close(fd);
        return;
    }
    if (!valid_padding(req)) {
        http_reply(fd, 400);
        close(fd);
        return;
    }
    std::string rest = req.path.substr(prefix.size());
    std::string session_id = rest, seq_str;
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        session_id = rest.substr(0, slash);
        seq_str = rest.substr(slash + 1);
    }
    if (session_id.empty()) {  // stream-one not supported (not CDN-suitable)
        http_reply(fd, 400);
        close(fd);
        return;
    }
    auto session = upsert_session(session_id);
    if (!session) {
        http_reply(fd, 503);
        close(fd);
        return;
    }
    if (req.method == "GET" && seq_str.empty()) {
        // stream-down
        bool expected = false;
        if (!session->get_bound.compare_exchange_strong(expected, true)) {
            http_reply(fd, 403);
            close(fd);
            return;
        }
        http_reply(fd, 200, "Content-Type: text/event-stream\r\n", true);
        timeval notv{0, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &notv, sizeof(notv));
        uint8_t buf[32768];
        while (true) {
            size_t n = session->down.read_some(buf, sizeof(buf), 20000);
            if (n == 0) {
                // keepalive chunk check: closed?
                std::lock_guard<std::mutex> lk(session->down.mu);
                if (session->down.closed && session->down.buf.empty()) break;
                continue;
            }
            char head[32];
            int hl = std::snprintf(head, sizeof(head), "%zx\r\n", n);
            if (!send_all(fd, reinterpret_cast<uint8_t *>(head), hl) ||
                !send_all(fd, buf, n) ||
                !send_all(fd, reinterpret_cast<const uint8_t *>("\r\n"), 2))
                break;
        }
        send_all(fd, reinterpret_cast<const uint8_t *>("0\r\n\r\n"), 5);
        session->up.close();
        close(fd);
        return;
    }
    if (req.method != "GET" && seq_str.empty()) {
        // stream-up: long-lived POST body
        bool expected = false;
        if (!session->stream_post_bound.compare_exchange_strong(expected, true)) {
            http_reply(fd, 409);
            close(fd);
            return;
        }
        http_reply(fd, 200, "", true);
        timeval notv{0, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &notv, sizeof(notv));
        std::atomic<bool> post_done{false};
        std::mutex write_mu;
        std::thread pad_thread([&] {
            while (!post_done) {
                for (int i = 0; i < 25 && !post_done; i++)
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                if (post_done) break;
                std::string chunk = "64\r\n" + std::string(100, 'X') + "\r\n";
                std::lock_guard<std::mutex> lk(write_mu);
                if (!post_done)
                    send_all(fd, reinterpret_cast<const uint8_t *>(chunk.data()),
                             chunk.size());
            }
        });
        stream_body_to_queue(fd, req, session->up);
        post_done = true;
        pad_thread.join();
        session->up.close();
        send_all(fd, reinterpret_cast<const uint8_t *>("0\r\n\r\n"), 5);
        close(fd);
        return;
    }
    if (req.method != "GET" && !seq_str.empty()) {
        // packet-up
        uint64_t seq = std::strtoull(seq_str.c_str(), nullptr, 10);
        Bytes payload;
        if (!read_body_exact(fd, req, payload, 1000000)) {
            http_reply(fd, 413);
            close(fd);
            return;
        }
        session->push_packet(seq, payload);
        std::string conn_hdr =
            req.headers.count("connection") ? lower(req.headers["connection"]) : "";
        bool keep_alive = conn_hdr.find("close") == std::string::npos;
        http_reply(fd, 200, "Content-Length: 0\r\n", false, keep_alive);
        if (!keep_alive) {
            close(fd);
            return;
        }
        initial = req.next;
        continue;  // packet-up keep-alive: next POST on same connection
    }
    http_reply(fd, 405);
    close(fd);
    return;
    }
}

static bool parse_uuid(const std::string &s, Bytes &out) {
    std::string hex;
    for (char c : s)
        if (c != '-') hex += c;
    if (hex.size() != 32) return false;
    out.assign(16, 0);
    for (int i = 0; i < 16; i++)
        out[i] = static_cast<uint8_t>(
            (int)std::strtol(hex.substr(i * 2, 2).c_str(), nullptr, 16));
    return true;
}
static void genkey() {
    Bytes priv = rand_bytes(32), pub;
    x25519_pub(priv, pub);
    std::printf("Authentication: X25519, not Post-Quantum\n");
    std::printf("\"decryption\": \"mlkem768x25519plus.native.600s.%s\"\n",
                b64url_encode(priv).c_str());
    std::printf("\"encryption\": \"mlkem768x25519plus.native.0rtt.%s\"\n\n",
                b64url_encode(pub).c_str());
    Bytes seed = rand_bytes(64), sk(2400), ek(1184);
    int rc = PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(ek.data(), sk.data(), seed.data()); (void)rc;
    std::printf("Authentication: ML-KEM-768, Post-Quantum\n");
    std::printf("\"decryption\": \"mlkem768x25519plus.native.600s.%s\"\n",
                b64url_encode(seed).c_str());
    std::printf("\"encryption\": \"mlkem768x25519plus.native.0rtt.%s\"\n",
                b64url_encode(ek).c_str());
}
int main(int argc, char **argv) {
    std::signal(SIGPIPE, SIG_IGN);
    std::vector<std::string> args(argv + 1, argv + argc);
    if (!args.empty() && args[0] == "genkey") {
        genkey();
        return 0;
    }
    std::string decryption = "none";
    // first pass: --config
    for (size_t i = 0; i + 1 < args.size(); i++) {
        if (args[i] != "--config") continue;
        std::ifstream in(args[i + 1]);
        if (!in) {
            std::fprintf(stderr, "无法打开配置文件 %s\n", args[i + 1].c_str());
            return 1;
        }
        std::string line;
        while (std::getline(in, line)) {
            size_t eq = line.find('=');
            if (eq == std::string::npos || line.empty() || line[0] == '#')
                continue;
            std::string k = line.substr(0, eq), v = line.substr(eq + 1);
            if (k == "port") { long p; if (parse_long_safe(v,p)) CFG.port=(int)p; }
            else if (k == "host") CFG.host = v;
            else if (k == "path") CFG.path = v;
            else if (k == "decryption") decryption = v;
            else if (k == "allow_private") CFG.allow_private = v == "1";
            else if (k == "uuid") {
                Bytes u;
                if (parse_uuid(v, u)) CFG.uuids.insert(to_str(u));
            }
        }
    }
    for (size_t i = 0; i < args.size(); i++) {
        auto need = [&](const char *name) -> std::string {
            if (i + 1 >= args.size()) {
                std::fprintf(stderr, "%s needs a value\n", name);
                std::exit(1);
            }
            return args[++i];
        };
        if (args[i] == "--config") { need("--config"); }
        else if (args[i] == "--port") { long p; if (!parse_long_safe(need("--port"),p)) return 2; CFG.port=(int)p; }
        else if (args[i] == "--host") CFG.host = need("--host");
        else if (args[i] == "--path") CFG.path = need("--path");
        else if (args[i] == "--uuid") {
            Bytes u;
            if (!parse_uuid(need("--uuid"), u)) {
                std::fprintf(stderr, "bad uuid\n");
                return 1;
            }
            CFG.uuids.insert(to_str(u));
        } else if (args[i] == "--decryption") decryption = need("--decryption");
        else if (args[i] == "--allow-private") CFG.allow_private = true;
        else {
            std::printf(
                "用法:\n"
                "  %s genkey\n"
                "  %s --port 8080 --host example.com --path /xxxx "
                "--uuid <uuid> --decryption <mlkem768x25519plus...|none>\n",
                argv[0], argv[0]);
            return args[i] == "-h" || args[i] == "--help" ? 0 : 1;
        }
    }
    if (CFG.uuids.empty()) {
        std::fprintf(stderr, "至少需要一个 --uuid\n");
        return 1;
    }
    if (CFG.path.empty() || CFG.path[0] != '/') CFG.path = "/" + CFG.path;
    while (CFG.path.size() > 1 && CFG.path.back() == '/') CFG.path.pop_back();
    if (!parse_decryption(decryption)) {
        std::fprintf(stderr, "decryption 解析失败\n");
        return 1;
    }
    int listen_fd = socket(AF_INET6, SOCK_STREAM, 0);
    int one = 1, zero = 0;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(static_cast<uint16_t>(CFG.port));
    if (bind(listen_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 512) != 0) {
        std::perror("bind/listen");
        return 1;
    }
    std::printf("vless-xhttp-cpp listening on :%d path=%s enc=%s "
                "(stream-up + packet-up, plaintext HTTP origin)\n",
                CFG.port, CFG.path.c_str(), CFG.enc ? "on" : "off");
    std::fflush(stdout);
    std::thread([] {
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(30));
            int64_t now = std::time(nullptr);
            std::vector<std::shared_ptr<Session>> idle;
            {
                std::lock_guard<std::mutex> lk(g_sessions_mu);
                for (auto &[id, sess] : g_sessions)
                    if (now - sess->last_activity > 900) idle.push_back(sess);
            }
            for (auto &sess : idle) {
                sess->up.close();
                sess->down.close();
                int tfd = sess->target_fd.load();
                if (tfd >= 0) shutdown(tfd, SHUT_RDWR);
            }
        }
    }).detach();
    while (true) {
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd < 0) continue;
        int nodelay = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        std::thread(handle_conn, fd).detach();
    }
}
