// vless-xhttp-cpp: C++ 原生 VLESS + XHTTP + VLESS Encryption 服务端核心
// 适合 Cloudflare CDN 的模式: stream-up (需开 gRPC) + packet-up
// 源站明文回源 (Flexible + Origin Rules), 不依赖 Xray。
// 注意: CF 开 gRPC 后 stream-up POST 以 h2c (HTTP/2 明文) 回源,
// GET/packet-up 以 HTTP/1.1 回源, 故同一端口双协议嗅探。
// ML-KEM-768 使用 vendored mlkem-native (见 MLKEM-LICENSE), 其余密码学用 OpenSSL。
#include <sys/eventfd.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <csignal>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <poll.h>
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
    if (RAND_bytes(b.data(), static_cast<int>(n)) != 1) {
        std::fprintf(stderr, "RAND_bytes failed\n");
        std::abort();  // fail closed: never use predictable bytes
    }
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
using CipherCtx = std::shared_ptr<EVP_CIPHER_CTX>;
static CipherCtx new_cipher_ctx() {
    return CipherCtx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
}
struct Aead {
    bool use_aes = true;
    Bytes key;                // 32
    uint8_t nonce[12] = {};   // counter, big-endian increment before use
    CipherCtx enc, dec;       // key schedule reused across records
    void init(const Bytes &ctx, const Bytes &united_key, bool aes) {
        use_aes = aes;
        key = blake3::derive_key(to_str(ctx), united_key, 32);
        std::memset(nonce, 0, sizeof(nonce));
        enc.reset();
        dec.reset();
    }
    void next_nonce() {
        for (int i = 11; i >= 0; i--)
            if (++nonce[i] != 0) break;
    }
    bool nonce_is_max() const {
        for (int i = 0; i < 12; i++)
            if (nonce[i] != 255) return false;
        return true;
    }
    bool prepare(CipherCtx &c, int encrypt) {
        if (c) return true;
        c = new_cipher_ctx();
        const EVP_CIPHER *cipher =
            use_aes ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
        return c &&
               EVP_CipherInit_ex(c.get(), cipher, nullptr, nullptr, nullptr, encrypt) == 1 &&
               EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
               EVP_CipherInit_ex(c.get(), nullptr, nullptr, key.data(), nullptr, encrypt) == 1;
    }
    // out must hold n + 16 bytes; iv == nullptr uses the counter nonce
    bool seal_to(uint8_t *out, const uint8_t *pt, size_t n, const uint8_t *aad,
                 size_t aad_len, const uint8_t *iv = nullptr) {
        if (!iv) { next_nonce(); iv = nonce; }
        int len = 0, flen = 0;
        return prepare(enc, 1) &&
               EVP_EncryptInit_ex(enc.get(), nullptr, nullptr, nullptr, iv) == 1 &&
               (!aad_len || EVP_EncryptUpdate(enc.get(), nullptr, &len, aad,
                                              static_cast<int>(aad_len)) == 1) &&
               EVP_EncryptUpdate(enc.get(), out, &len, pt, static_cast<int>(n)) == 1 &&
               EVP_EncryptFinal_ex(enc.get(), out + len, &flen) == 1 &&
               EVP_CIPHER_CTX_ctrl(enc.get(), EVP_CTRL_AEAD_GET_TAG, 16, out + n) == 1;
    }
    Bytes seal(const Bytes &pt, const Bytes &aad, const Bytes &iv = {}) {
        Bytes out(pt.size() + 16);
        if (!seal_to(out.data(), pt.data(), pt.size(), aad.data(), aad.size(),
                     iv.empty() ? nullptr : iv.data()))
            out.clear();
        return out;
    }
    bool open(const Bytes &ct, const Bytes &aad, Bytes &pt) {
        if (ct.size() < 16) return false;
        next_nonce();
        pt.resize(ct.size() - 16);
        uint8_t dummy[16];
        uint8_t *dst = pt.empty() ? dummy : pt.data();
        int len = 0, flen = 0;
        return prepare(dec, 0) &&
               EVP_DecryptInit_ex(dec.get(), nullptr, nullptr, nullptr, nonce) == 1 &&
               (aad.empty() || EVP_DecryptUpdate(dec.get(), nullptr, &len, aad.data(),
                                                 static_cast<int>(aad.size())) == 1) &&
               EVP_DecryptUpdate(dec.get(), dst, &len, ct.data(),
                                 static_cast<int>(pt.size())) == 1 &&
               EVP_CIPHER_CTX_ctrl(dec.get(), EVP_CTRL_AEAD_SET_TAG, 16,
                                   const_cast<uint8_t *>(ct.data() + pt.size())) == 1 &&
               EVP_DecryptFinal_ex(dec.get(), dst + len, &flen) == 1;
    }
};
static const Bytes MAX_NONCE(12, 255);

// AES-256-CTR stream for xor modes: key = BLAKE3-derive("VLESS", key)
struct CtrStream {
    CipherCtx ctx;
    void init(const Bytes &k, const Bytes &iv) {
        Bytes key = blake3::derive_key("VLESS", k, 32);
        ctx = new_cipher_ctx();
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.data(), iv.data());
    }
    void xor_apply(uint8_t *data, size_t len) {
        int l = 0;
        if (len) EVP_EncryptUpdate(ctx.get(), data, &l, data, static_cast<int>(len));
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
// eventfd that wakes an h2c loop when one of its session queues changes;
// shared_ptr so a queue outliving the connection never writes a reused fd
struct Waker {
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ~Waker() { if (fd >= 0) close(fd); }
    void wake() { uint64_t v = 1; ssize_t r = write(fd, &v, 8); (void)r; }
    void clear() { uint64_t v; ssize_t r = read(fd, &v, 8); (void)r; }
};
struct ByteQueue {
    // a session queue can be shared by several h2c connections (stream-up
    // on one, packet-up on another); notify all of them, not just the last
    // registrant. weak_ptr so dead connections drop out (and their eventfd
    // closes) instead of accumulating
    std::vector<std::weak_ptr<Waker>> wakers;  // guarded by mu
    void add_waker(const std::shared_ptr<Waker> &w) {
        std::lock_guard<std::mutex> lk(mu);
        for (auto it = wakers.begin(); it != wakers.end();) {
            auto cur = it->lock();
            if (!cur) it = wakers.erase(it);
            else if (cur == w) return;
            else ++it;
        }
        wakers.push_back(w);
    }
    void notify_waker() {  // call with mu held
        for (auto it = wakers.begin(); it != wakers.end();) {
            auto cur = it->lock();
            if (!cur) it = wakers.erase(it);
            else { cur->wake(); ++it; }
        }
    }
    std::mutex mu;
    std::condition_variable cv;
    std::condition_variable cv_space;
    std::deque<Bytes> chunks;
    size_t head = 0, total = 0;
    bool closed = false;
    static constexpr size_t kCap = 256 * 1024;  // backpressure bound (v1.7: per-session queues were the RSS driver; 256KB still covers BDP, producer blocks earlier)
    // false = queue closed, data dropped
    bool push(const uint8_t *data, size_t len) {
        size_t off = 0;
        while (off < len) {
            std::unique_lock<std::mutex> lk(mu);
            cv_space.wait(lk, [&] { return closed || total < kCap; });
            if (closed) return false;
            size_t take = std::min({len - off, kCap - total, size_t(65536)});
            if (!chunks.empty() && chunks.back().size() + take <= 65536)
                chunks.back().insert(chunks.back().end(), data + off, data + off + take);
            else
                chunks.emplace_back(data + off, data + off + take);
            off += take;
            total += take;
            notify_waker();
            lk.unlock();
            cv.notify_all();
        }
        return true;
    }
    bool push(const Bytes &b) { return push(b.data(), b.size()); }
    // non-blocking push for the h2c event loop: queues what fits, returns
    // bytes queued (0 with closed=true means queue closed, drop the rest)
    size_t try_push(const uint8_t *data, size_t len, bool &closed_out) {
        std::lock_guard<std::mutex> lk(mu);
        closed_out = closed;
        if (closed) return 0;
        if (total >= kCap) return 0;  // total can exceed cap via mixed paths
        size_t take = std::min(len, kCap - total);
        size_t off = 0;
        while (off < take) {
            size_t n = std::min(take - off, size_t(65536));
            if (!chunks.empty() && chunks.back().size() + n <= 65536)
                chunks.back().insert(chunks.back().end(), data + off,
                                     data + off + n);
            else
                chunks.emplace_back(data + off, data + off + n);
            off += n;
        }
        total += take;
        if (take) { cv.notify_all(); notify_waker(); }
        return take;
    }
    void close() {
        {
            std::lock_guard<std::mutex> lk(mu);
            closed = true;
            notify_waker();
        }
        cv.notify_all();
        cv_space.notify_all();
    }
    bool is_closed() {
        std::lock_guard<std::mutex> lk(mu);
        return closed;
    }
    bool drained() {
        std::lock_guard<std::mutex> lk(mu);
        return closed && total == 0;
    }
    // returns bytes read (0 = closed and empty, or timeout)
    size_t read_some(uint8_t *out, size_t max_len, int timeout_ms = -1) {
        std::unique_lock<std::mutex> lk(mu);
        auto ready = [&] { return total > 0 || closed; };
        if (timeout_ms < 0) cv.wait(lk, ready);
        else if (!cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), ready))
            return 0;
        size_t got = 0;
        while (got < max_len && !chunks.empty()) {
            Bytes &front = chunks.front();
            size_t n = std::min(max_len - got, front.size() - head);
            std::memcpy(out + got, front.data() + head, n);
            got += n;
            head += n;
            if (head == front.size()) {
                chunks.pop_front();
                head = 0;
            }
        }
        total -= got;
        if (got) notify_waker();  // space freed
        lk.unlock();
        if (got) cv_space.notify_all();
        return got;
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
        return total;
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
    std::vector<Bytes> nfs_mlkem_sks; // cached 2400B mlkem sk (empty = x25519)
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
    if (s.empty()) return false;
    errno = 0; char *end = nullptr;
    long long v = std::strtoll(s.c_str(), &end, 10);
    while (end && (*end==' '||*end=='\t')) end++;
    if (errno || !end || *end) return false;
    out = v; return true;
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
    if (sf < 0 || sf > 65535 || st < 0 || st > 65535 || (st && st < sf)) return false;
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
        Bytes pub, mlkem_sk;
        if (k.size() == 32) {
            if (!x25519_pub(k, pub)) return false;
            CFG.relays_len += 64;
        } else {
            mlkem_sk.assign(2400, 0);
            pub.assign(1184, 0);
            if (PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(pub.data(),
                                                          mlkem_sk.data(),
                                                          k.data()) != 0)
                return false;
            CFG.relays_len += 1088 + 32;
        }
        CFG.nfs_pkeys.push_back(pub);
        CFG.nfs_mlkem_sks.push_back(mlkem_sk);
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
static void store_ticket(const Bytes &ticket, const Bytes &pfs_key) {
    static int64_t last_sweep = 0;
    std::lock_guard<std::mutex> lk(g_ticket_mu);
    int64_t now = std::time(nullptr);
    if (now - last_sweep >= 30) {
        last_sweep = now;
        for (auto it = g_tickets.begin(); it != g_tickets.end();)
            if (it->second.expire < now) it = g_tickets.erase(it);
            else ++it;
    }
    // full: evict one (keys are random); its owner just falls back to 1-RTT
    if (g_tickets.size() >= 16384) g_tickets.erase(g_tickets.begin());
    TicketSession &ts = g_tickets[ticket];
    ts.pfs_key = pfs_key;
    ts.expire = now + std::max(CFG.seconds_from, CFG.seconds_to) + 120;
}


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
            nfs_key.assign(32, 0);
            if (PQCP_MLKEM_NATIVE_MLKEM768_dec(
                    nfs_key.data(), relays.data() + off,
                    CFG.nfs_mlkem_sks[j].data()) != 0)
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
    if (seconds > 0) store_ticket(ticket, pfs_key);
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
    bool write_plain(const uint8_t *d, size_t n) { return down->push(d, n); }
    bool write_plain(const Bytes &b) { return down->push(b); }
    size_t read_plain(uint8_t *out, size_t n) { return up->read_some(out, n); }
    bool read_plain_exact(uint8_t *out, size_t n) { return up->read_exact(out, n); }
};

// ---------- outbound ----------
static bool is_private_v4(uint32_t ip) {
    uint8_t a = ip >> 24, b = (ip >> 16) & 255, c = (ip >> 8) & 255;
    return a == 10 || a == 127 || a == 0 || (a == 172 && b >= 16 && b <= 31) ||
           (a == 192 && b == 168) || (a == 192 && b == 0 && c == 0) ||
           (a == 198 && (b == 18 || b == 19)) || (a == 169 && b == 254) ||
           (a == 100 && b >= 64 && b <= 127) || a >= 224;
}
static uint32_t be32(const uint8_t *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
static bool is_private_ip(const sockaddr *sa) {
    if (CFG.allow_private) return false;
    if (sa->sa_family == AF_INET)
        return is_private_v4(
            ntohl(reinterpret_cast<const sockaddr_in *>(sa)->sin_addr.s_addr));
    if (sa->sa_family != AF_INET6) return true;
    const uint8_t *p = reinterpret_cast<const sockaddr_in6 *>(sa)->sin6_addr.s6_addr;
    static const uint8_t zero[12] = {};
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const uint8_t nat64[12] = {0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
    if (!std::memcmp(p, zero, 12)) return true;  // ::, ::1, v4-compatible
    if (!std::memcmp(p, mapped, 12) || !std::memcmp(p, nat64, 12))
        return is_private_v4(be32(p + 12));
    // local-use NAT64 64:ff9b:1::/48: block whole prefix (local translation)
    static const uint8_t nat64_local[6] = {0, 0x64, 0xff, 0x9b, 0, 0x01};
    if (!std::memcmp(p, nat64_local, 6)) return true;
    if (p[0] == 0x20 && p[1] == 0x02) return is_private_v4(be32(p + 2));  // 6to4
    return (p[0] == 0xfe && (p[1] & 0x80)) || (p[0] & 0xfe) == 0xfc || p[0] == 0xff;
}
struct Addr { sockaddr_storage sa; socklen_t len; int family; };
static int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}
// getaddrinfo results cached 60s; families interleaved for connect racing
static std::vector<Addr> resolve_tcp(const std::string &host, int port) {
    static std::mutex mu;
    static std::map<std::string, std::pair<int64_t, std::vector<Addr>>> cache;
    std::string key = host + '\0' + std::to_string(port);
    {
        std::lock_guard<std::mutex> lk(mu);
        auto it = cache.find(key);
        if (it != cache.end() && it->second.first > now_ms()) return it->second.second;
    }
    addrinfo hints{}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0)
        return {};
    std::vector<Addr> fam[2], out;
    int first = res ? res->ai_family : AF_INET;
    for (auto *ai = res; ai; ai = ai->ai_next) {
        if (is_private_ip(ai->ai_addr)) continue;
        Addr a{};
        std::memcpy(&a.sa, ai->ai_addr, ai->ai_addrlen);
        a.len = ai->ai_addrlen;
        a.family = ai->ai_family;
        fam[ai->ai_family == first ? 0 : 1].push_back(a);
    }
    freeaddrinfo(res);
    for (size_t i = 0; i < std::max(fam[0].size(), fam[1].size()) && out.size() < 6; i++)
        for (auto &f : fam)
            if (i < f.size()) out.push_back(f[i]);
    std::lock_guard<std::mutex> lk(mu);
    if (cache.size() >= 2048) cache.clear();
    if (!out.empty()) cache[key] = {now_ms() + 60000, out};
    return out;
}
// start the next address every 250ms (or at once on failure), first wins
static int dial_tcp(const std::string &host, int port) {
    std::vector<Addr> addrs = resolve_tcp(host, port);
    std::vector<pollfd> ps;
    size_t next = 0;
    int winner = -1;
    const int64_t deadline = now_ms() + 10000;
    int64_t next_start = 0;
    while (winner < 0 && now_ms() < deadline) {
        if (next < addrs.size() && (ps.empty() || now_ms() >= next_start)) {
            const Addr &a = addrs[next++];
            int fd = socket(a.family, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) continue;
            if (connect(fd, reinterpret_cast<const sockaddr *>(&a.sa), a.len) == 0) {
                winner = fd;
                break;
            }
            if (errno != EINPROGRESS) { close(fd); continue; }
            ps.push_back({fd, POLLOUT, 0});
            next_start = now_ms() + 250;
        }
        if (ps.empty()) {
            if (next >= addrs.size()) break;
            continue;
        }
        int64_t until = next < addrs.size() ? std::min(next_start, deadline) : deadline;
        int r = poll(ps.data(), ps.size(), std::max<int64_t>(0, until - now_ms()));
        if (r < 0 && errno != EINTR) break;
        for (size_t i = 0; r > 0 && i < ps.size();) {
            if (!ps[i].revents) { i++; continue; }
            int err = 0;
            socklen_t el = sizeof(err);
            getsockopt(ps[i].fd, SOL_SOCKET, SO_ERROR, &err, &el);
            int fd = ps[i].fd;
            ps.erase(ps.begin() + i);
            if (!err && winner < 0) winner = fd;
            else { close(fd); next_start = 0; }
        }
    }
    for (auto &p : ps) close(p.fd);
    if (winner >= 0) {
        fcntl(winner, F_SETFL, fcntl(winner, F_GETFL, 0) & ~O_NONBLOCK);
        int one = 1;
        setsockopt(winner, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return winner;
}
static bool send_all(int fd, const uint8_t *d, size_t n) {
    while (n) {
        ssize_t w = send(fd, d, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        d += w;
        n -= w;
    }
    return true;
}

// ---------- XHTTP session state (packet-up only) ----------
struct Session {
    ByteQueue up, down;
    std::atomic<bool> get_bound{false};
    std::atomic<bool> stream_post_bound{false};
    std::atomic<bool> authed{false};
    std::atomic<int64_t> last_activity{std::time(nullptr)};
    const int64_t created = std::time(nullptr);
    std::mutex mu;       // reorder buffer
    std::mutex drain_mu; // serializes in-order push to up queue
    std::map<uint64_t, Bytes> reorder;
    size_t reorder_bytes = 0;
    size_t reorder_head_off = 0;  // bytes of reorder[next_seq] already queued
    uint64_t next_seq = 0;
    std::mutex fd_mu;  // outbound sockets, so abort() never hits a reused fd
    std::set<int> target_fds;

    void touch() { last_activity = std::time(nullptr); }
    void add_target(int fd) {
        std::lock_guard<std::mutex> lk(fd_mu);
        target_fds.insert(fd);
        if (down.is_closed()) shutdown(fd, SHUT_RDWR);
    }
    void close_target(int fd) {
        if (fd < 0) return;
        std::lock_guard<std::mutex> lk(fd_mu);
        target_fds.erase(fd);
        close(fd);
    }
    void abort() {
        up.close();
        down.close();
        std::lock_guard<std::mutex> lk(fd_mu);
        for (int fd : target_fds) shutdown(fd, SHUT_RDWR);
    }
    // true = packet stored (or already delivered); false = dropped by bounds.
    // Non-blocking mode never exceeds the 256KB queue cap: packets that do
    // not fit stay in the (8MB-bounded) reorder buffer until housekeep
    // drains them as the consumer frees space. push_force bypassed the cap
    // and let unauthenticated packet-up flood RSS (v1.9 audit).
    bool push_packet(uint64_t seq, const Bytes &payload, bool block = true) {
        // Blocking callers wait (up to 60s, inside CF's ~100s origin
        // timeout) for reorder room instead of silently dropping the
        // packet; duplicate/already-delivered seqs exit at once.
        for (int waited = 0;; waited++) {
            if (up.is_closed()) return false;  // session aborted: don't wait out 60s
            {
                std::lock_guard<std::mutex> lk(mu);
                touch();
                if (seq < next_seq) return true;
                if (reorder.count(seq)) return true;
                // the missing head packet is exempt from the 8MB cap:
                // without it the buffer can never drain (payload itself
                // is capped at 1MB by both callers, so overshoot is bounded)
                bool over = seq > next_seq + 1024 ||
                            (seq != next_seq &&
                             (reorder.size() > 1024 ||
                              reorder_bytes + payload.size() > 8 * 1024 * 1024));
                if (!over) {
                    reorder_bytes += payload.size();
                    reorder[seq] = payload;
                    break;
                }
                if (!block || waited >= 6000) return false;
            }
            usleep(10000);
        }
        if (block) drain_up_blocking();
        else drain_up_nonblock();
        return true;
    }
    bool packet_delivered(uint64_t seq) {
        std::lock_guard<std::mutex> lk(mu);
        return seq < next_seq;
    }
    void drain_up_nonblock() {
        std::unique_lock<std::mutex> dl(drain_mu, std::try_to_lock);
        if (!dl.owns_lock()) return;  // a blocking drain is already working
        while (true) {
            Bytes chunk;
            {
                std::lock_guard<std::mutex> lk(mu);
                auto it = reorder.find(next_seq);
                if (it == reorder.end()) return;
                if (reorder_head_off >= it->second.size()) {
                    reorder_bytes -= it->second.size();
                    reorder.erase(it);
                    next_seq++;
                    reorder_head_off = 0;
                    continue;
                }
                chunk.assign(it->second.begin() + reorder_head_off,
                             it->second.end());
            }
            bool closed = false;
            size_t n = up.try_push(chunk.data(), chunk.size(), closed);
            std::lock_guard<std::mutex> lk(mu);
            if (closed) {  // session gone: free everything, acks unblock
                reorder.clear();
                reorder_bytes = 0;
                reorder_head_off = 0;
                return;
            }
            if (n == 0) return;  // queue full, housekeep retries on wake
            reorder_head_off += n;
            auto it = reorder.find(next_seq);
            if (it != reorder.end() && reorder_head_off >= it->second.size()) {
                reorder_bytes -= it->second.size();
                reorder.erase(it);
                next_seq++;
                reorder_head_off = 0;
            }
        }
    }
    void drain_up_blocking() {
        std::lock_guard<std::mutex> dl(drain_mu);
        while (true) {
            Bytes chunk;
            {
                std::lock_guard<std::mutex> lk(mu);
                auto it = reorder.find(next_seq);
                if (it == reorder.end()) return;
                chunk.assign(it->second.begin() + reorder_head_off,
                             it->second.end());
                reorder_bytes -= it->second.size();
                reorder.erase(it);
                next_seq++;
                reorder_head_off = 0;
            }
            if (!chunk.empty() && !up.push(chunk)) return;  // closed
        }
    }
};

template <typename Stream>
static void run_vless(Stream &s, ByteQueue &down_q, Session &session) {
    uint8_t ver = 0;
    if (!s.read_plain_exact(&ver, 1) || ver != 0) return;
    Bytes uuid(16);
    if (!s.read_plain_exact(uuid.data(), 16)) return;
    if (!CFG.uuids.count(to_str(uuid))) return;
    session.authed = true;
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
        session.add_target(fd);
        s.write_plain(resp);
        std::thread up_thread([&] {
            uint8_t buf[32768];
            while (true) {
                size_t n = s.read_plain(buf, sizeof(buf));
                if (n == 0) break;
                session.touch();
                if (!send_all(fd, buf, n)) break;
            }
            shutdown(fd, SHUT_WR);
        });
        uint8_t buf[32768];
        while (true) {
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            session.touch();
            if (!s.write_plain(buf, n)) break;
        }
        shutdown(fd, SHUT_RDWR);
        session.up.close();  // wake up_thread
        up_thread.join();
        session.close_target(fd);
        down_q.close();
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
        session.add_target(fd);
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
        down_thread.join();
        session.close_target(fd);
        down_q.close();
    }
}

static std::mutex g_sessions_mu;
static std::map<std::string, std::shared_ptr<Session>> g_sessions;

static void erase_session(const std::string &id,
                          const std::shared_ptr<Session> &s) {
    std::lock_guard<std::mutex> lk(g_sessions_mu);
    auto it = g_sessions.find(id);
    if (it != g_sessions.end() && it->second == s) g_sessions.erase(it);
}
static std::shared_ptr<Session> upsert_session(const std::string &id) {
    std::lock_guard<std::mutex> lk(g_sessions_mu);
    auto it = g_sessions.find(id);
    if (it != g_sessions.end()) return it->second;
    if (g_sessions.size() >= 4096) return nullptr;
    size_t unauthed = 0;
    for (auto &kv : g_sessions)
        if (!kv.second->authed) unauthed++;
    if (unauthed >= 256) return nullptr;  // cap pre-auth session/thread flood
    auto s = std::make_shared<Session>();
    g_sessions[id] = s;
    std::thread([s, id] {
        try {
            if (CFG.enc) {
                EncStream es;
                es.up = &s->up;
                es.down = &s->down;
                if (enc_handshake(es)) run_vless(es, s->down, *s);
            } else {
                PlainStream ps{&s->up, &s->down};
                run_vless(ps, s->down, *s);
            }
        } catch (const std::exception &e) {
            std::fprintf(stderr, "session error: %s\n", e.what());
        }
        s->up.close();
        s->down.close();
        // keep buffered reply for a late GET; reaper cleans the rest
        if (s->get_bound) erase_session(id, s);
    }).detach();
    return s;
}
// reap: GET never arrives (30s), never authed (60s), idle (15min)
static void reaper() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        int64_t now = std::time(nullptr);
        std::vector<std::shared_ptr<Session>> dead;
        {
            std::lock_guard<std::mutex> lk(g_sessions_mu);
            for (auto it = g_sessions.begin(); it != g_sessions.end();) {
                auto &sess = it->second;
                if ((!sess->get_bound && now - sess->created >= 30) ||
                    (!sess->authed && now - sess->created >= 60) ||
                    now - sess->last_activity > 900) {
                    dead.push_back(sess);
                    it = g_sessions.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto &sess : dead) sess->abort();
    }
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
    int64_t deadline = std::time(nullptr) + 60;  // slow-loris bound
    while (data.find("\r\n\r\n") == std::string::npos) {
        if (data.size() > 65536 || std::time(nullptr) > deadline) return false;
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
        if (colon != std::string::npos && colon > 0) {
            std::string name = lower(h.substr(0, colon));
            bool bad_name = false;
            for (char c : name)
                if (!(std::isalnum((unsigned char)c) || c=='-' || c=='_')) bad_name = true;
            if (bad_name) return false;
            if (name == "content-length" && req.headers.count(name)) return false;
            std::string v = h.substr(colon + 1);
            size_t b = v.find_first_not_of(" \t");
            req.headers[name] =
                b == std::string::npos ? "" : v.substr(b);
        }
        if (e == std::string::npos) break;
        pos = e + 2;
    }
    // TE+CL coexistence: ambiguous body framing (smuggling), reject outright
    if (req.headers.count("transfer-encoding") &&
        req.headers.count("content-length"))
        return false;
    return true;
}
static void http_reply(int fd, int code, const std::string &extra = "",
                       bool chunked = false, bool keep_alive = false) {
    std::string pad(100 + rand_bytes(2)[0] % 900, 'X');
    std::string resp = "HTTP/1.1 " + std::to_string(code) +
                       (code == 200 ? " OK" : code == 400 ? " Bad Request" :
                        code == 403 ? " Forbidden" : code == 404 ? " Not Found" :
                        code == 405 ? " Method Not Allowed" :
                        code == 409 ? " Conflict" : code == 413 ? " Payload Too Large" :
                        code == 414 ? " URI Too Long" :
                        code == 503 ? " Service Unavailable" : " Error") +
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
                // consume trailer lines until the empty line, else the
                // leftover CRLF breaks the next keep-alive request parse;
                // recv timeout bounds a peer that never terminates
                size_t trailer = 0;
                while (true) {
                    size_t teol = buf.find("\r\n");
                    while (teol == std::string::npos) {
                        if (trailer + buf.size() > 8192) return false;
                        if (!fill()) return false;
                        teol = buf.find("\r\n");
                    }
                    trailer += teol + 2;
                    if (trailer > 8192) return false;
                    buf.erase(0, teol + 2);
                    if (teol == 0) break;
                }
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


// POST without seq: long-lived request body carrying the uplink (stream-up).
// Replies 200 chunked immediately and sends a padding chunk every 25s so
// intermediaries do not time the stream out.
static void serve_stream_up(int fd, HttpRequest &req, Session &session) {
    http_reply(fd, 200, "", true);
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    std::thread pad_thread([&] {
        std::unique_lock<std::mutex> lk(mu);
        while (!cv.wait_for(lk, std::chrono::seconds(25), [&] { return done; })) {
            std::string pad(100 + rand_bytes(2)[0] % 900, 'X');
            char head[16];
            std::snprintf(head, sizeof(head), "%zx\r\n", pad.size());
            std::string chunk = head + pad + "\r\n";
            if (!send_all(fd, reinterpret_cast<const uint8_t *>(chunk.data()),
                          chunk.size()))
                break;
        }
    });
    std::string buf = req.leftover;
    int64_t closed_at = 0;
    auto aborted = [&] {
        if (!session.up.is_closed()) return false;
        if (!closed_at) closed_at = std::time(nullptr);
        return std::time(nullptr) - closed_at >= 10;
    };
    auto fill = [&]() -> bool {  // false = EOF/error/abort
        for (;;) {
            if (aborted()) return false;
            pollfd p{fd, POLLIN, 0};
            int r = poll(&p, 1, 1000);
            if (r < 0 && errno == EINTR) continue;
            if (r == 0) continue;
            char tmp[32768];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return false;
            buf.append(tmp, n);
            return true;
        }
    };
    auto sink = [&](const char *d, size_t n) {
        session.touch();
        return session.up.push(reinterpret_cast<const uint8_t *>(d), n);
    };
    bool io_err = false;
    auto it_te = req.headers.find("transfer-encoding");
    auto it_cl = req.headers.find("content-length");
    if (it_te != req.headers.end() &&
        lower(it_te->second).find("chunked") != std::string::npos) {
        while (true) {
            size_t eol = buf.find("\r\n");
            while (eol == std::string::npos) {
                if (buf.size() > 4096 || !fill()) { io_err = true; break; }
                eol = buf.find("\r\n");
            }
            if (io_err) break;
            std::string hex = buf.substr(0, buf.find(';', 0) < eol ? buf.find(';', 0) : eol);
            errno = 0;
            char *end = nullptr;
            long chunk = std::strtol(hex.c_str(), &end, 16);
            if (errno || end == hex.c_str() || *end || chunk < 0 ||
                chunk > 16 * 1024 * 1024) { io_err = true; break; }
            buf.erase(0, eol + 2);
            if (chunk == 0) break;
            size_t remain = static_cast<size_t>(chunk);
            while (remain) {
                if (buf.empty() && !fill()) { io_err = true; break; }
                size_t take = std::min(remain, buf.size());
                if (!sink(buf.data(), take)) { io_err = true; break; }
                buf.erase(0, take);
                remain -= take;
            }
            if (io_err) break;
            while (buf.size() < 2)
                if (!fill()) { io_err = true; break; }
            if (io_err || buf.compare(0, 2, "\r\n") != 0) { io_err = true; break; }
            buf.erase(0, 2);
        }
    } else if (it_cl != req.headers.end()) {
        long len;
        if (!parse_long_safe(it_cl->second, len) || len < 0) {
            io_err = true;
        } else {
            size_t remain = static_cast<size_t>(len);
            while (remain) {
                if (buf.empty() && !fill()) { io_err = true; break; }
                size_t take = std::min(remain, buf.size());
                if (!sink(buf.data(), take)) { io_err = true; break; }
                buf.erase(0, take);
                remain -= take;
            }
        }
    } else {  // until close
        while (true) {
            if (!buf.empty()) {
                if (!sink(buf.data(), buf.size())) break;
                buf.clear();
            }
            if (!fill()) break;
        }
    }
    {
        std::lock_guard<std::mutex> lk(mu);
        done = true;
    }
    cv.notify_all();
    pad_thread.join();
    session.up.close();
    if (!io_err) send_all(fd, reinterpret_cast<const uint8_t *>("0\r\n\r\n"), 5);
}

// ---------- HTTP/2 cleartext (h2c) origin ----------
// Cloudflare with gRPC enabled forwards stream-up POSTs to a Flexible
// origin as h2c prior-knowledge (PRI * HTTP/2.0), not HTTP/1.1 chunked.
// Without this, CF gets a 404 to the preface and the client times out.
struct H2Stream {
    std::string method, path, authority;
    std::map<std::string, std::string> headers;
    std::shared_ptr<Session> session;
    enum Kind { NONE, STREAM_UP, PACKET_UP, GET_DOWN } kind = NONE;
    bool dead = false;
    bool responded = false;
    bool finished = false;
    uint64_t seq = 0;
    Bytes packet;
    Bytes down_buf;  // capacity reused across reads, never re-zeroed
    size_t down_len = 0;
    size_t down_off = 0;
    Bytes pending;  // stream-up bytes not yet queued (backpressure)
    size_t pending_off = 0;
    bool end_pending = false;  // END_STREAM seen, close up once drained
    bool awaiting_ack = false; // packet-up: 200 held back until queue has room
    Bytes pad;                 // stream-up keepalive padding in flight
    size_t pad_off = 0;
    bool pad_in_flight = false;  // submitted, not yet fully read by nghttp2
    int64_t last_pad = 0;
};
struct H2Conn {
    std::shared_ptr<Waker> waker = std::make_shared<Waker>();
    std::map<int32_t, std::shared_ptr<H2Stream>> streams;
};
// value must outlive the submit call: pass string literals or c_str() of
// a live std::string, never a temporary (dangling nv corrupts headers)
static nghttp2_nv h2_nv(const char *name, const char *value) {
    return {(uint8_t *)name, (uint8_t *)value, std::strlen(name),
            std::strlen(value), NGHTTP2_NV_FLAG_NONE};
}
static void h2_respond(nghttp2_session *sess, int32_t sid, int code,
                       const std::string &content_type, bool end_stream) {
    std::string pad(100 + rand_bytes(2)[0] % 900, 'X');
    std::string status = std::to_string(code);
    std::vector<nghttp2_nv> nva;
    nva.push_back(h2_nv(":status", status.c_str()));
    if (!content_type.empty())
        nva.push_back(h2_nv("content-type", content_type.c_str()));
    nva.push_back(h2_nv("x-padding", pad.c_str()));
    nva.push_back(h2_nv("x-accel-buffering", "no"));
    nva.push_back(h2_nv("cache-control", "no-store"));
    nva.push_back(h2_nv("access-control-allow-origin", "*"));
    nghttp2_submit_headers(sess,
                           end_stream ? NGHTTP2_FLAG_END_STREAM
                                      : NGHTTP2_FLAG_NONE,
                           sid, nullptr, nva.data(), nva.size(), nullptr);
}
static ssize_t h2_down_read(nghttp2_session *, int32_t, uint8_t *buf,
                            size_t length, uint32_t *data_flags,
                            nghttp2_data_source *source, void *) {
    auto *st = static_cast<H2Stream *>(source->ptr);
    if (st->down_off >= st->down_len) {
        if (st->down_buf.size() < 32768) st->down_buf.resize(32768);
        size_t n = st->session->down.read_some(st->down_buf.data(), 32768, 0);
        if (n == 0) {
            st->down_len = 0;
            st->down_off = 0;
            if (st->session->down.drained()) {
                *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                return 0;
            }
            return NGHTTP2_ERR_DEFERRED;
        }
        st->down_len = n;
        st->down_off = 0;
    }
    size_t n = std::min(length, st->down_len - st->down_off);
    std::memcpy(buf, st->down_buf.data() + st->down_off, n);
    st->down_off += n;
    return static_cast<ssize_t>(n);
}
static int h2_on_begin_headers(nghttp2_session *sess,
                               const nghttp2_frame *frame, void *user_data) {
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
        return 0;
    auto *conn = static_cast<H2Conn *>(user_data);
    auto st = std::make_shared<H2Stream>();
    conn->streams[frame->hd.stream_id] = st;
    nghttp2_session_set_stream_user_data(sess, frame->hd.stream_id, st.get());
    return 0;
}
static int h2_on_header(nghttp2_session *, const nghttp2_frame *frame,
                        const uint8_t *name, size_t namelen,
                        const uint8_t *value, size_t valuelen, uint8_t,
                        void *user_data) {
    auto *conn = static_cast<H2Conn *>(user_data);
    auto it = conn->streams.find(frame->hd.stream_id);
    if (it == conn->streams.end()) return 0;
    auto &st = it->second;
    if (valuelen > 16384 || st->headers.size() > 64) { st->dead = true; return 0; }
    std::string n(reinterpret_cast<const char *>(name), namelen);
    std::string v(reinterpret_cast<const char *>(value), valuelen);
    if (n == ":method") st->method = v;
    else if (n == ":path") st->path = v;
    else if (n == ":authority") st->authority = v;
    else if (!n.empty() && n[0] != ':') st->headers[lower(n)] = v;
    return 0;
}
static void h2_validate(nghttp2_session *sess, int32_t sid, H2Stream &st,
                        const std::shared_ptr<Waker> &waker) {
    auto fail = [&](int code) {
        st.dead = true;
        st.responded = true;
        h2_respond(sess, sid, code, "", true);
    };
    if (st.dead) return fail(400);
    if (!CFG.host.empty()) {
        std::string host = st.authority;
        size_t colon = host.rfind(':');
        if (colon != std::string::npos) host = host.substr(0, colon);
        if (lower(host) != lower(CFG.host)) return fail(404);
    }
    std::string path = st.path, query;
    size_t q = path.find('?');
    if (q != std::string::npos) {
        query = path.substr(q + 1);
        path = path.substr(0, q);
    }
    std::string prefix = CFG.path + "/";
    if (path.rfind(prefix, 0) != 0) return fail(404);
    HttpRequest req;
    req.headers = st.headers;
    req.query = query;
    if (!valid_padding(req)) return fail(400);
    std::string rest = path.substr(prefix.size());
    std::string session_id = rest, seq_str;
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        session_id = rest.substr(0, slash);
        seq_str = rest.substr(slash + 1);
    }
    if (session_id.size() > 128) return fail(414);
    if (session_id.empty()) return fail(400);
    st.session = upsert_session(session_id);
    if (!st.session) return fail(503);
    if (st.method == "GET" && seq_str.empty()) {
        bool expected = false;
        if (!st.session->get_bound.compare_exchange_strong(expected, true))
            return fail(403);
        st.kind = H2Stream::GET_DOWN;
        st.session->down.add_waker(waker);
        st.responded = true;
        h2_respond(sess, sid, 200, "text/event-stream", false);
        nghttp2_data_provider prd;
        prd.source.ptr = &st;
        prd.read_callback = h2_down_read;
        nghttp2_submit_data(sess, NGHTTP2_FLAG_END_STREAM, sid, &prd);
        return;
    }
    if (st.method != "POST" && st.method != "PUT" && st.method != "PATCH")
        return fail(405);
    if (seq_str.empty()) {  // stream-up: reply headers now, body streams in
        if (st.session->stream_post_bound.exchange(true)) return fail(409);
        st.kind = H2Stream::STREAM_UP;
        st.session->up.add_waker(waker);
        st.last_pad = std::time(nullptr);
        st.responded = true;
        h2_respond(sess, sid, 200, "application/grpc", false);
        return;
    }
    bool seq_ok = seq_str.size() <= 19;
    for (char c : seq_str)
        if (!std::isdigit((unsigned char)c)) seq_ok = false;
    if (!seq_ok) return fail(400);
    st.seq = std::strtoull(seq_str.c_str(), nullptr, 10);
    st.kind = H2Stream::PACKET_UP;
    st.session->up.add_waker(waker);
}
static void h2_finish(nghttp2_session *sess, int32_t sid, H2Stream &st,
                      H2Conn &conn) {
    if (st.dead || st.finished) return;
    st.finished = true;
    if (st.kind == H2Stream::STREAM_UP) {
        if (st.pending_off < st.pending.size()) {
            st.end_pending = true;  // main loop drains, then closes+trailer
            return;
        }
        st.session->up.close();
        nghttp2_nv trailer[] = {h2_nv("grpc-status", "0")};
        nghttp2_submit_trailer(sess, sid, trailer, 1);
    } else if (st.kind == H2Stream::PACKET_UP) {
        bool stored = st.session->push_packet(st.seq, st.packet, false);
        Bytes().swap(st.packet);
        if (!stored) {
            // dropped by bounds: never fake a 200, the upload stream
            // has a hole; 503 + abort so the client reconnects
            st.session->abort();
            st.responded = true;
            h2_respond(sess, sid, 503, "", true);
            return;
        }
        // hold back at most 32 acks per connection+session; acking the
        // rest at once (data is in the reorder buffer) keeps stream
        // slots free for the missing seq's retry
        int held = 0;
        for (auto &[osid, ost] : conn.streams)
            if (ost->awaiting_ack && ost->session == st.session) held++;
        if (!st.session->packet_delivered(st.seq) &&
            !st.session->up.is_closed() && held < 32)
            st.awaiting_ack = true;
        else {
            st.responded = true;
            h2_respond(sess, sid, 200, "", true);
        }
    }
}
static int h2_on_frame_recv(nghttp2_session *sess, const nghttp2_frame *frame,
                            void *user_data) {
    auto *conn = static_cast<H2Conn *>(user_data);
    auto it = conn->streams.find(frame->hd.stream_id);
    if (it == conn->streams.end()) return 0;
    auto &st = *it->second;
    if (frame->hd.type == NGHTTP2_HEADERS &&
        (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS) && !st.responded &&
        st.kind == H2Stream::NONE)
        h2_validate(sess, frame->hd.stream_id, st, conn->waker);
    if ((frame->hd.type == NGHTTP2_HEADERS ||
         frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        h2_finish(sess, frame->hd.stream_id, st, *conn);
    return 0;
}
static int h2_on_data_chunk(nghttp2_session *sess, uint8_t, int32_t sid,
                            const uint8_t *data, size_t len, void *user_data) {
    auto *conn = static_cast<H2Conn *>(user_data);
    auto it = conn->streams.find(sid);
    if (it == conn->streams.end()) return 0;
    auto &st = *it->second;
    if (st.dead || !st.session) {
        nghttp2_session_consume(sess, sid, len);
        return 0;
    }
    st.session->touch();
    if (st.kind == H2Stream::STREAM_UP) {
        // never block the connection loop on one session's backpressure:
        // buffer (bounded by the stream window) and consume flow control
        // only as bytes actually enter the session queue
        st.pending.insert(st.pending.end(), data, data + len);
    } else if (st.kind == H2Stream::PACKET_UP) {
        if (st.packet.size() + len > 1000000) {
            st.dead = true;
            nghttp2_submit_rst_stream(sess, NGHTTP2_FLAG_NONE, sid,
                                      NGHTTP2_CANCEL);
            nghttp2_session_consume(sess, sid, len);
            return 0;
        }
        st.packet.insert(st.packet.end(), data, data + len);
        nghttp2_session_consume(sess, sid, len);
    } else {
        nghttp2_session_consume(sess, sid, len);
    }
    return 0;
}
// drain stream-up pending buffers into session queues, consuming h2 flow
// control for what moved; returns true if anything is still pending
static bool h2_drain_pending(nghttp2_session *sess, H2Conn &conn) {
    bool any = false;
    for (auto &[sid, st] : conn.streams) {
        if (st->kind != H2Stream::STREAM_UP || !st->session) continue;
        while (st->pending_off < st->pending.size()) {
            bool closed = false;
            size_t n = st->session->up.try_push(
                st->pending.data() + st->pending_off,
                st->pending.size() - st->pending_off, closed);
            if (n) {
                st->pending_off += n;
                nghttp2_session_consume(sess, sid, n);
            }
            if (closed) {
                // consume discarded bytes too: manual flow control only
                // replenishes the connection window on consume, and
                // nghttp2 does no window accounting on stream close, so
                // dropping pending silently leaks connection window
                size_t remaining = st->pending.size() - st->pending_off;
                if (remaining) nghttp2_session_consume(sess, sid, remaining);
                st->pending.clear();
                st->pending_off = 0;
                if (!st->dead) {
                    st->dead = true;
                    nghttp2_submit_rst_stream(sess, NGHTTP2_FLAG_NONE, sid,
                                              NGHTTP2_CANCEL);
                }
                break;
            }
            if (n == 0) break;  // queue full, retry next loop
        }
        if (st->pending_off == st->pending.size()) {
            st->pending.clear();
            st->pending_off = 0;
            if (st->end_pending && !st->dead) {
                st->end_pending = false;
                st->session->up.close();
                nghttp2_nv trailer[] = {h2_nv("grpc-status", "0")};
                nghttp2_submit_trailer(sess, sid, trailer, 1);
            }
        } else {
            any = true;
            // compact occasionally so pending does not grow unboundedly
            if (st->pending_off > 65536) {
                st->pending.erase(st->pending.begin(),
                                  st->pending.begin() + st->pending_off);
                st->pending_off = 0;
            }
        }
    }
    return any;
}
// one padding DATA chunk without END_STREAM (client discards stream-up reply body)
static ssize_t h2_pad_read(nghttp2_session *, int32_t, uint8_t *buf, size_t length,
                           uint32_t *data_flags, nghttp2_data_source *source, void *) {
    auto *st = static_cast<H2Stream *>(source->ptr);
    size_t n = std::min(length, st->pad.size() - st->pad_off);
    std::memcpy(buf, st->pad.data() + st->pad_off, n);
    st->pad_off += n;
    if (st->pad_off == st->pad.size()) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        st->pad_in_flight = false;
    }
    return static_cast<ssize_t>(n);
}
static void h2_housekeep(nghttp2_session *sess, H2Conn &conn, int64_t now) {
    for (auto &[sid, st] : conn.streams) {
        if (st->dead) continue;
        if (st->awaiting_ack) {
            st->session->drain_up_nonblock();
            // ack once queued; if the session was reaped/aborted (up
            // closed) ack too, otherwise the stream (and this connection)
            // would be pinned forever waiting for queue room
            if (st->session->packet_delivered(st->seq) ||
                st->session->up.is_closed()) {
                st->awaiting_ack = false;
                st->responded = true;
                h2_respond(sess, sid, 200, "", true);
            }
        }
        // never overwrite pad/pad_off while nghttp2 may still read the
        // previous chunk; wait until h2_pad_read reports EOF
        if (st->kind == H2Stream::STREAM_UP && !st->finished &&
            !st->pad_in_flight && now - st->last_pad >= 25) {
            Bytes pad(100 + rand_bytes(2)[0] % 900, 'X');
            nghttp2_data_provider prd;
            prd.source.ptr = st.get();
            prd.read_callback = h2_pad_read;
            st->pad.swap(pad);
            st->pad_off = 0;
            if (nghttp2_submit_data(sess, NGHTTP2_FLAG_NONE, sid, &prd) == 0) {
                st->pad_in_flight = true;
                st->last_pad = now;
            } else {
                Bytes().swap(st->pad);
            }
        }
    }
}
static int h2_on_stream_close(nghttp2_session *sess, int32_t sid, uint32_t,
                              void *user_data) {
    auto *conn = static_cast<H2Conn *>(user_data);
    auto it = conn->streams.find(sid);
    if (it != conn->streams.end()) {
        auto &st = *it->second;
        // RST with undrained pending: consume the discarded bytes so
        // the connection window is replenished (consume replenishes
        // the connection window even when the stream is already gone)
        if (st.pending_off < st.pending.size())
            nghttp2_session_consume(sess, sid,
                                    st.pending.size() - st.pending_off);
        if (st.kind == H2Stream::STREAM_UP && st.session)
            st.session->up.close();
        if (st.kind == H2Stream::GET_DOWN && st.session)
            st.session->up.close();
        conn->streams.erase(it);
    }
    return 0;
}
static void serve_h2c(int fd) {
    nghttp2_session_callbacks *cb = nullptr;
    if (nghttp2_session_callbacks_new(&cb) != 0) return;
    nghttp2_session_callbacks_set_on_begin_headers_callback(
        cb, h2_on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cb, h2_on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, h2_on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
        cb, h2_on_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(
        cb, h2_on_stream_close);
    H2Conn conn;
    nghttp2_session *sess = nullptr;
    // manual flow control: a slow session exhausts only its own stream
    // window instead of head-of-line blocking the whole connection
    nghttp2_option *opt = nullptr;
    nghttp2_option_new(&opt);
    nghttp2_option_set_no_auto_window_update(opt, 1);
    int rc = nghttp2_session_server_new2(&sess, cb, &conn, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cb);
    if (rc != 0) return;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    nghttp2_settings_entry iv[] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 128},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20},
    };
    nghttp2_submit_settings(sess, NGHTTP2_FLAG_NONE, iv, 2);
    // connection window 16MB (v1.5 value restored in v1.7; v1.6 cut was the wrong lever)
    // per stream 1MB: one clogged stream must not stall every other stream
    // (4MB in the v1.9 draft only raised pending RSS; origin RTT is tiny)
    nghttp2_session_set_local_window_size(sess, NGHTTP2_FLAG_NONE, 0, 16 << 20);
    // non-blocking send: unsent bytes stay in out_buf, poll watches POLLOUT;
    // a slow reader cannot pin this loop (and every other stream on it)
    std::string out_buf;
    size_t out_off = 0;
    int64_t last_recv = std::time(nullptr);
    int64_t last_send = last_recv;
    auto flush = [&]() -> bool {
        for (;;) {
            if (out_off == out_buf.size()) {
                out_buf.clear();
                out_off = 0;
                // batch frames so one send() carries several
                while (out_buf.size() < 65536) {
                    const uint8_t *out = nullptr;
                    ssize_t n = nghttp2_session_mem_send(sess, &out);
                    if (n < 0) return false;
                    if (n == 0) break;
                    out_buf.append(reinterpret_cast<const char *>(out),
                                   static_cast<size_t>(n));
                }
                if (out_buf.empty()) return true;
            }
            ssize_t w = send(fd, out_buf.data() + out_off,
                             out_buf.size() - out_off, MSG_NOSIGNAL);
            if (w > 0) {
                out_off += static_cast<size_t>(w);
                last_send = std::time(nullptr);
                continue;
            }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return true;  // retry on POLLOUT
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
    };
    std::vector<uint8_t> buf(65536);
    while (nghttp2_session_want_read(sess) ||
           nghttp2_session_want_write(sess) || out_off < out_buf.size()) {
        int64_t now = std::time(nullptr);
        h2_drain_pending(sess, conn);
        h2_housekeep(sess, conn, now);
        for (auto &[sid, st] : conn.streams)
            if (st->kind == H2Stream::GET_DOWN && !st->dead)
                nghttp2_session_resume_data(sess, sid);
        if (!flush()) break;
        // an idle tunnel (SSH, push) must survive: only drop a connection
        // with no streams, or one whose peer stopped taking data
        if (conn.streams.empty() && now - last_recv > 300) break;
        if (out_off < out_buf.size() && now - last_send > 120) break;
        pollfd ps[2] = {{fd, static_cast<short>(POLLIN |
                             (out_off < out_buf.size() ? POLLOUT : 0)), 0},
                        {conn.waker->fd, POLLIN, 0}};
        int r = poll(ps, 2, 1000);
        if (r < 0 && errno == EINTR) continue;
        if (r > 0 && ps[1].revents) conn.waker->clear();
        pollfd &p = ps[0];
        if (r > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(fd, buf.data(), buf.size(), 0);
            if (n == 0) break;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                errno != EINTR)
                break;
            if (n > 0) {
                last_recv = std::time(nullptr);
                if (nghttp2_session_mem_recv(sess, buf.data(),
                                             static_cast<size_t>(n)) < 0)
                    break;
            }
        }
    }
    flush();
    // abrupt disconnect: nghttp2_session_del fires no stream-close
    // callbacks, so unfinished stream-up/get-down sessions would linger
    // until the reaper; close their queues to wake run_vless now
    for (auto &[sid, st] : conn.streams) {
        if (!st->session) continue;
        if (st->kind == H2Stream::STREAM_UP ||
            st->kind == H2Stream::GET_DOWN) {
            st->session->up.close();
            st->session->down.close();
        }
    }
    nghttp2_session_del(sess);
}

static std::atomic<int> g_conns{0};
static constexpr int kMaxConns = 8192;
static void handle_conn(int fd) {
    timeval tv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    // bound blocking sends: a client that stops reading must not pin the
    // thread (or pad_thread's lock) until TCP retransmit timeout
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    {  // h2c prior-knowledge sniff (CF gRPC origin leg)
        static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        char peek[24];
        for (int i = 0; i < 20; i++) {
            ssize_t n = recv(fd, peek, sizeof(peek), MSG_PEEK);
            if (n <= 0) break;
            size_t m = std::min<size_t>(static_cast<size_t>(n), 24);
            if (std::memcmp(peek, kPreface, m) != 0) break;
            if (n >= 24) {
                serve_h2c(fd);
                close(fd);
                return;
            }
            pollfd p{fd, POLLIN, 0};
            if (poll(&p, 1, 100) <= 0) break;
        }
    }
    std::string initial;
    bool reused = false;
    while (true) {
    HttpRequest req;
    // CDNs pool origin connections; closing an idle one early causes 520s
    if (reused && initial.empty()) {
        // EINTR is not a timeout: keep waiting out the 300s deadline
        int64_t deadline = now_ms() + 300 * 1000;
        for (;;) {
            int64_t left = deadline - now_ms();
            if (left <= 0) { close(fd); return; }
            pollfd p{fd, POLLIN, 0};
            int r = poll(&p, 1, static_cast<int>(left));
            if (r > 0) break;
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            return;
        }
    }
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
    if (session_id.size() > 128) {
        http_reply(fd, 414);
        close(fd);
        return;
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
        // size line + data + CRLF go out in one send (was 3 packets per chunk)
        std::vector<uint8_t> buf(16 + 65536 + 2);
        while (true) {
            size_t n = session->down.read_some(buf.data() + 16, 65536, 1000);
            if (n == 0) {
                if (session->down.drained()) break;
                char c;  // notice a CDN/client that hung up an idle download
                ssize_t r = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
                if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                    session->abort();
                    break;
                }
                continue;
            }
            char head[16];
            int hl = std::snprintf(head, sizeof(head), "%zx\r\n", n);
            std::memcpy(buf.data() + 16 - hl, head, hl);
            std::memcpy(buf.data() + 16 + n, "\r\n", 2);
            if (!send_all(fd, buf.data() + 16 - hl, hl + n + 2)) {
                session->abort();
                break;
            }
        }
        send_all(fd, reinterpret_cast<const uint8_t *>("0\r\n\r\n"), 5);
        session->up.close();
        close(fd);
        return;
    }
    if (req.method != "GET" && seq_str.empty()) {
        // stream-up
        if (req.method != "POST" && req.method != "PUT" &&
            req.method != "PATCH") {
            http_reply(fd, 405);
            close(fd);
            return;
        }
        if (session->stream_post_bound.exchange(true)) {
            http_reply(fd, 409);
            close(fd);
            return;
        }
        serve_stream_up(fd, req, *session);
        close(fd);
        return;
    }
    if (req.method != "GET" && !seq_str.empty()) {
        // packet-up
        bool seq_ok = !seq_str.empty() && seq_str.size() <= 19;
        for (char c : seq_str) if (!std::isdigit((unsigned char)c)) seq_ok = false;
        if (!seq_ok) { http_reply(fd, 400); close(fd); return; }
        uint64_t seq = std::strtoull(seq_str.c_str(), nullptr, 10);
        Bytes payload;
        if (!read_body_exact(fd, req, payload, 1000000)) {
            http_reply(fd, 413);
            close(fd);
            return;
        }
        if (!session->push_packet(seq, payload)) {
            // dropped by bounds after the 60s wait: 503 + abort,
            // never fake a 200 over a hole in the upload stream
            session->abort();
            http_reply(fd, 503);
            close(fd);
            return;
        }
        std::string conn_hdr =
            req.headers.count("connection") ? lower(req.headers["connection"]) : "";
        bool keep_alive = conn_hdr.find("close") == std::string::npos;
        http_reply(fd, 200, "Content-Length: 0\r\n", false, keep_alive);
        if (!keep_alive) {
            close(fd);
            return;
        }
        initial = req.next;
        reused = true;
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
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.assign(16, 0);
    for (int i = 0; i < 16; i++) {
        int hi = hv(hex[i * 2]), lo = hv(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}
static void genkey() {
    Bytes priv = rand_bytes(32), pub;
    if (!x25519_pub(priv, pub)) {
        std::fprintf(stderr, "x25519_pub failed\n");
        std::exit(1);
    }
    std::printf("Authentication: X25519, not Post-Quantum\n");
    std::printf("\"decryption\": \"mlkem768x25519plus.native.600s.%s\"\n",
                b64url_encode(priv).c_str());
    std::printf("\"encryption\": \"mlkem768x25519plus.native.0rtt.%s\"\n\n",
                b64url_encode(pub).c_str());
    Bytes seed = rand_bytes(64), sk(2400), ek(1184);
    int rc = PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(ek.data(), sk.data(), seed.data());
    if (rc != 0) {
        std::fprintf(stderr, "ML-KEM keypair failed\n");
        std::exit(1);
    }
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
    int one = 1, zero = 0;
    // dual stack; fall back to IPv4 where IPv6 is disabled
    auto listen_on = [&](int family) {
        int fd = socket(family, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_storage ss{};
        socklen_t len;
        if (family == AF_INET6) {
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
            auto *a = reinterpret_cast<sockaddr_in6 *>(&ss);
            a->sin6_family = AF_INET6;
            a->sin6_port = htons(static_cast<uint16_t>(CFG.port));
            len = sizeof(*a);
        } else {
            auto *a = reinterpret_cast<sockaddr_in *>(&ss);
            a->sin_family = AF_INET;
            a->sin_port = htons(static_cast<uint16_t>(CFG.port));
            len = sizeof(*a);
        }
        if (bind(fd, reinterpret_cast<sockaddr *>(&ss), len) != 0 || listen(fd, 1024) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    };
    int listen_fd = listen_on(AF_INET6);
    if (listen_fd < 0) listen_fd = listen_on(AF_INET);
    if (listen_fd < 0) {
        std::perror("bind/listen");
        return 1;
    }
#ifdef __GLIBC__
    mallopt(M_ARENA_MAX, 2);  // many threads: cap per-thread heap arenas
#endif
    std::printf("vless-xhttp-cpp listening on :%d path=%s enc=%s "
                "(stream-up + packet-up, plaintext HTTP origin)\n",
                CFG.port, CFG.path.c_str(), CFG.enc ? "on" : "off");
    std::fflush(stdout);
    std::thread(reaper).detach();
    while (true) {
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd < 0) {
            if (errno != EINTR) usleep(50000);  // EMFILE: don't spin a core
            continue;
        }
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        if (g_conns >= kMaxConns) { close(fd); continue; }
        int nodelay = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        g_conns++;
        std::thread([](int cfd) {
            try {
                handle_conn(cfd);
            } catch (const std::exception &e) {
                std::fprintf(stderr, "connection error: %s\n", e.what());
            }
            g_conns--;
        }, fd).detach();
    }
}
