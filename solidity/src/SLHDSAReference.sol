// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {PreHash} from "./PreHash.sol";
import {Sha512Reference} from "./Sha512Reference.sol";

/// The SLH-DSA parameter sets with SHA-2 (FIPS 205 table 2, section 11.2).
enum ParameterSet {
    SHA2_128s,
    SHA2_128f,
    SHA2_192s,
    SHA2_192f,
    SHA2_256s,
    SHA2_256f
}

/// @title SLHDSAReference
/// @notice SLH-DSA verification (FIPS 205) written to mirror the standard's
/// algorithms one to one, for every SHA-2 parameter set. It is the oracle the
/// optimised verifiers are tested against, not a gas-efficient verifier.
/// Malformed input (lengths, context over 255 bytes, unknown pre-hash) makes
/// every function return false; nothing reverts on input.
library SLHDSAReference {
    struct Params {
        uint256 n;
        uint256 h;
        uint256 d;
        uint256 hPrime;
        uint256 a;
        uint256 k;
        uint256 m;
        uint256 signatureBytes;
    }

    uint256 internal constant LG_W = 4;
    uint256 internal constant W = 16;
    uint256 internal constant LEN2 = 3;
    uint256 internal constant CONTEXT_BYTES_MAX = 255;
    /// Category 1 sets hash H, T and H_msg with SHA-256, the others with SHA-512.
    uint256 internal constant N_SHA256_ONLY = 16;
    uint256 internal constant SHA256_BLOCK_BYTES = 64;
    uint256 internal constant SHA512_BLOCK_BYTES = 128;
    uint256 internal constant SHA256_DIGEST_BYTES = 32;
    uint256 internal constant SHA512_DIGEST_BYTES = 64;

    uint256 internal constant WOTS_HASH = 0;
    uint256 internal constant WOTS_PK = 1;
    uint256 internal constant TREE = 2;
    uint256 internal constant FORS_TREE = 3;
    uint256 internal constant FORS_ROOTS = 4;

    uint8 internal constant DOMAIN_PURE = 0;
    uint8 internal constant DOMAIN_PREHASH = 1;

    function parameters(ParameterSet set) internal pure returns (Params memory) {
        if (set == ParameterSet.SHA2_128s) return Params(16, 63, 7, 9, 12, 14, 30, 7856);
        if (set == ParameterSet.SHA2_128f) return Params(16, 66, 22, 3, 6, 33, 34, 17088);
        if (set == ParameterSet.SHA2_192s) return Params(24, 63, 7, 9, 14, 17, 39, 16224);
        if (set == ParameterSet.SHA2_192f) return Params(24, 66, 22, 3, 8, 33, 42, 35664);
        if (set == ParameterSet.SHA2_256s) return Params(32, 64, 8, 8, 14, 22, 47, 29792);
        return Params(32, 68, 17, 4, 9, 35, 49, 49856);
    }

    function len1(Params memory p) internal pure returns (uint256) {
        return 8 * p.n / LG_W;
    }

    function len(Params memory p) internal pure returns (uint256) {
        return len1(p) + LEN2;
    }

    /// Algorithm 24, slh_verify.
    function verify(
        ParameterSet set,
        bytes memory publicKey,
        bytes memory message,
        bytes memory context,
        bytes memory signature
    ) internal pure returns (bool) {
        if (context.length > CONTEXT_BYTES_MAX) return false;
        bytes memory mPrime = abi.encodePacked(DOMAIN_PURE, uint8(context.length), context, message);
        return verifyInternal(set, publicKey, mPrime, signature);
    }

    /// Algorithm 25, hash_slh_verify, with PH(M) computed by the caller.
    function verifyPrehashed(
        ParameterSet set,
        bytes memory publicKey,
        uint8 preHash,
        bytes memory digest,
        bytes memory context,
        bytes memory signature
    ) internal pure returns (bool) {
        if (context.length > CONTEXT_BYTES_MAX) return false;
        uint256 digestBytes = PreHash.digestBytes(preHash);
        if (digestBytes == 0) return false;
        if (digest.length != digestBytes) return false;
        bytes memory mPrime =
            abi.encodePacked(DOMAIN_PREHASH, uint8(context.length), context, PreHash.oid(preHash), digest);
        return verifyInternal(set, publicKey, mPrime, signature);
    }

    /// Algorithm 20, slh_verify_internal.
    function verifyInternal(ParameterSet set, bytes memory publicKey, bytes memory mPrime, bytes memory signature)
        internal
        pure
        returns (bool)
    {
        Params memory p = parameters(set);
        if (publicKey.length != 2 * p.n) return false;
        if (signature.length != p.signatureBytes) return false;
        bytes memory pkSeed = slice(publicKey, 0, p.n);
        bytes memory pkRoot = slice(publicKey, p.n, p.n);
        (bytes memory md, uint256 idxTree, uint256 idxLeaf) =
            splitDigest(p, hashMessage(p, slice(signature, 0, p.n), pkSeed, pkRoot, mPrime));
        uint256 adrs = 0;
        adrs = setTreeAddress(adrs, idxTree);
        adrs = setTypeAndClear(adrs, FORS_TREE);
        adrs = setKeyPairAddress(adrs, idxLeaf);
        bytes memory pkFors = forsPkFromSig(p, forsSignature(p, signature), md, pkSeed, adrs);
        return htVerify(p, pkFors, htSignature(p, signature), pkSeed, idxTree, idxLeaf, pkRoot);
    }

    /// SIG_FORS: k(1 + a) n bytes after R.
    function forsSignature(Params memory p, bytes memory signature) internal pure returns (bytes memory) {
        return slice(signature, p.n, p.k * (1 + p.a) * p.n);
    }

    /// SIG_HT: the (h + d len) n bytes after SIG_FORS.
    function htSignature(Params memory p, bytes memory signature) internal pure returns (bytes memory sigHt) {
        uint256 start = p.n + p.k * (1 + p.a) * p.n;
        sigHt = slice(signature, start, signature.length - start);
        assert(sigHt.length == (p.h + p.d * len(p)) * p.n);
    }

    /// Lines 7 to 13 of algorithm 20: md, idx_tree and idx_leaf from the digest.
    function splitDigest(Params memory p, bytes memory digest)
        internal
        pure
        returns (bytes memory md, uint256 idxTree, uint256 idxLeaf)
    {
        uint256 mdBytes = ceilDiv(p.k * p.a, 8);
        uint256 treeBytes = ceilDiv(p.h - p.h / p.d, 8);
        uint256 leafBytes = ceilDiv(p.h / p.d, 8);
        assert(mdBytes + treeBytes + leafBytes == p.m);
        md = slice(digest, 0, mdBytes);
        idxTree = toInt(slice(digest, mdBytes, treeBytes)) % (1 << (p.h - p.h / p.d));
        idxLeaf = toInt(slice(digest, mdBytes + treeBytes, leafBytes)) % (1 << (p.h / p.d));
    }

    /// Algorithm 17, fors_pkFromSig.
    function forsPkFromSig(Params memory p, bytes memory sigFors, bytes memory md, bytes memory pkSeed, uint256 adrs)
        internal
        pure
        returns (bytes memory)
    {
        uint256[] memory indices = base2b(md, p.a, p.k);
        bytes memory roots = "";
        for (uint256 i = 0; i < p.k; i++) {
            roots = bytes.concat(roots, forsTreeRoot(p, sigFors, i, indices[i], pkSeed, adrs));
        }
        uint256 forsPkAdrs = setTypeAndClear(adrs, FORS_ROOTS);
        forsPkAdrs = setKeyPairAddress(forsPkAdrs, getKeyPairAddress(adrs));
        return hashT(p, pkSeed, forsPkAdrs, roots);
    }

    /// Lines 3 to 17 of algorithm 17: the root of FORS tree i.
    function forsTreeRoot(
        Params memory p,
        bytes memory sigFors,
        uint256 i,
        uint256 index,
        bytes memory pkSeed,
        uint256 adrs
    ) internal pure returns (bytes memory) {
        adrs = setTreeHeight(adrs, 0);
        adrs = setTreeIndex(adrs, (i << p.a) + index);
        bytes memory sk = slice(sigFors, i * (p.a + 1) * p.n, p.n);
        bytes memory auth = slice(sigFors, i * (p.a + 1) * p.n + p.n, p.a * p.n);
        return rootFromAuthPath(p, hashF(p, pkSeed, adrs, sk), auth, index, p.a, pkSeed, adrs);
    }

    /// The tree climb shared by algorithm 17 (lines 7 to 17) and algorithm 11
    /// (lines 8 to 16): hash a node up height levels with its authentication path.
    function rootFromAuthPath(
        Params memory p,
        bytes memory node,
        bytes memory auth,
        uint256 index,
        uint256 height,
        bytes memory pkSeed,
        uint256 adrs
    ) internal pure returns (bytes memory) {
        for (uint256 j = 0; j < height; j++) {
            bytes memory sibling = slice(auth, j * p.n, p.n);
            adrs = setTreeHeight(adrs, j + 1);
            if ((index >> j) % 2 == 0) {
                adrs = setTreeIndex(adrs, getTreeIndex(adrs) / 2);
                node = hashH(p, pkSeed, adrs, bytes.concat(node, sibling));
            } else {
                adrs = setTreeIndex(adrs, (getTreeIndex(adrs) - 1) / 2);
                node = hashH(p, pkSeed, adrs, bytes.concat(sibling, node));
            }
        }
        return node;
    }

    /// Algorithm 13, ht_verify.
    function htVerify(
        Params memory p,
        bytes memory message,
        bytes memory sigHt,
        bytes memory pkSeed,
        uint256 idxTree,
        uint256 idxLeaf,
        bytes memory pkRoot
    ) internal pure returns (bool) {
        uint256 xmssBytes = (p.hPrime + len(p)) * p.n;
        uint256 adrs = setTreeAddress(0, idxTree);
        bytes memory node = xmssPkFromSig(p, idxLeaf, slice(sigHt, 0, xmssBytes), message, pkSeed, adrs);
        for (uint256 j = 1; j < p.d; j++) {
            idxLeaf = idxTree % (1 << p.hPrime);
            idxTree = idxTree >> p.hPrime;
            adrs = setLayerAddress(adrs, j);
            adrs = setTreeAddress(adrs, idxTree);
            node = xmssPkFromSig(p, idxLeaf, slice(sigHt, j * xmssBytes, xmssBytes), node, pkSeed, adrs);
        }
        return keccak256(node) == keccak256(pkRoot);
    }

    /// Algorithm 11, xmss_pkFromSig.
    function xmssPkFromSig(
        Params memory p,
        uint256 idx,
        bytes memory sigXmss,
        bytes memory message,
        bytes memory pkSeed,
        uint256 adrs
    ) internal pure returns (bytes memory node) {
        adrs = setTypeAndClear(adrs, WOTS_HASH);
        adrs = setKeyPairAddress(adrs, idx);
        bytes memory sig = slice(sigXmss, 0, len(p) * p.n);
        node = wotsPkFromSig(p, sig, message, pkSeed, adrs);
        adrs = setTypeAndClear(adrs, TREE);
        adrs = setTreeIndex(adrs, idx);
        bytes memory auth = slice(sigXmss, len(p) * p.n, p.hPrime * p.n);
        node = rootFromAuthPath(p, node, auth, idx, p.hPrime, pkSeed, adrs);
    }

    /// Algorithm 8, wots_pkFromSig.
    function wotsPkFromSig(Params memory p, bytes memory sig, bytes memory message, bytes memory pkSeed, uint256 adrs)
        internal
        pure
        returns (bytes memory)
    {
        uint256[] memory digits = wotsDigits(p, message);
        bytes memory tmp = "";
        for (uint256 i = 0; i < len(p); i++) {
            adrs = setChainAddress(adrs, i);
            tmp = bytes.concat(tmp, chain(p, slice(sig, i * p.n, p.n), digits[i], W - 1 - digits[i], pkSeed, adrs));
        }
        uint256 wotsPkAdrs = setTypeAndClear(adrs, WOTS_PK);
        wotsPkAdrs = setKeyPairAddress(wotsPkAdrs, getKeyPairAddress(adrs));
        return hashT(p, pkSeed, wotsPkAdrs, tmp);
    }

    /// Lines 1 to 9 of algorithm 8: the message digits and the checksum digits.
    function wotsDigits(Params memory p, bytes memory message) internal pure returns (uint256[] memory digits) {
        digits = new uint256[](len(p));
        uint256[] memory messageDigits = base2b(message, LG_W, len1(p));
        uint256 csum = 0;
        for (uint256 i = 0; i < len1(p); i++) {
            digits[i] = messageDigits[i];
            csum += W - 1 - messageDigits[i];
        }
        csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8;
        uint256[] memory csumDigits = base2b(toByte(csum, ceilDiv(LEN2 * LG_W, 8)), LG_W, LEN2);
        for (uint256 i = 0; i < LEN2; i++) {
            digits[len1(p) + i] = csumDigits[i];
        }
    }

    /// Algorithm 5, chain.
    function chain(Params memory p, bytes memory x, uint256 i, uint256 s, bytes memory pkSeed, uint256 adrs)
        internal
        pure
        returns (bytes memory tmp)
    {
        tmp = x;
        for (uint256 j = i; j < i + s; j++) {
            adrs = setHashAddress(adrs, j);
            tmp = hashF(p, pkSeed, adrs, tmp);
        }
    }

    /// Algorithm 4, base_2b: out_len integers of b bits each, most significant first.
    function base2b(bytes memory x, uint256 b, uint256 outLen) internal pure returns (uint256[] memory out) {
        require(x.length * 8 >= b * outLen);
        out = new uint256[](outLen);
        uint256 inIndex = 0;
        uint256 bits = 0;
        uint256 total = 0;
        for (uint256 i = 0; i < outLen; i++) {
            while (bits < b) {
                total = (total << 8) + uint8(x[inIndex]);
                inIndex++;
                bits += 8;
            }
            bits -= b;
            out[i] = (total >> bits) % (1 << b);
        }
    }

    // ---------------------------------------------------------------- hashes (section 11.2)

    function hashMessage(Params memory p, bytes memory r, bytes memory pkSeed, bytes memory pkRoot, bytes memory m)
        internal
        pure
        returns (bytes memory)
    {
        if (p.n == N_SHA256_ONLY) {
            bytes32 inner = sha256(bytes.concat(r, pkSeed, pkRoot, m));
            return mgf1Sha256(bytes.concat(r, pkSeed, inner), p.m);
        }
        bytes memory innerWide = Sha512Reference.hash(bytes.concat(r, pkSeed, pkRoot, m));
        return mgf1Sha512(bytes.concat(r, pkSeed, innerWide), p.m);
    }

    function hashF(Params memory p, bytes memory pkSeed, uint256 adrs, bytes memory m1)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory input = bytes.concat(pkSeed, new bytes(SHA256_BLOCK_BYTES - p.n), compress(adrs), m1);
        return slice(abi.encodePacked(sha256(input)), 0, p.n);
    }

    function hashH(Params memory p, bytes memory pkSeed, uint256 adrs, bytes memory m2)
        internal
        pure
        returns (bytes memory)
    {
        return hashT(p, pkSeed, adrs, m2);
    }

    function hashT(Params memory p, bytes memory pkSeed, uint256 adrs, bytes memory ml)
        internal
        pure
        returns (bytes memory)
    {
        if (p.n == N_SHA256_ONLY) {
            bytes memory input = bytes.concat(pkSeed, new bytes(SHA256_BLOCK_BYTES - p.n), compress(adrs), ml);
            return slice(abi.encodePacked(sha256(input)), 0, p.n);
        }
        bytes memory wideInput = bytes.concat(pkSeed, new bytes(SHA512_BLOCK_BYTES - p.n), compress(adrs), ml);
        return slice(Sha512Reference.hash(wideInput), 0, p.n);
    }

    function mgf1Sha256(bytes memory seed, uint256 length) internal pure returns (bytes memory out) {
        out = "";
        for (uint32 counter = 0; out.length < length; counter++) {
            out = bytes.concat(out, sha256(bytes.concat(seed, bytes4(counter))));
        }
        out = slice(out, 0, length);
    }

    function mgf1Sha512(bytes memory seed, uint256 length) internal pure returns (bytes memory out) {
        out = "";
        for (uint32 counter = 0; out.length < length; counter++) {
            out = bytes.concat(out, Sha512Reference.hash(bytes.concat(seed, bytes4(counter))));
        }
        out = slice(out, 0, length);
    }

    // ---------------------------------------------------------------- ADRS (section 4.2)
    // As a 256-bit integer: layer in bits 224..255, tree address 128..223,
    // type 96..127, then the three words at 64..95, 32..63 and 0..31.

    uint256 private constant WORD_MASK = 0xffffffff;
    uint256 private constant TREE_MASK = (1 << 96) - 1;
    uint256 private constant LAYER_SHIFT = 224;
    uint256 private constant TREE_SHIFT = 128;
    uint256 private constant TYPE_SHIFT = 96;
    uint256 private constant KEY_PAIR_SHIFT = 64;
    uint256 private constant CHAIN_SHIFT = 32;

    function setLayerAddress(uint256 adrs, uint256 layer) internal pure returns (uint256) {
        return (adrs & ~(WORD_MASK << LAYER_SHIFT)) | (layer << LAYER_SHIFT);
    }

    function setTreeAddress(uint256 adrs, uint256 tree) internal pure returns (uint256) {
        require(tree <= TREE_MASK);
        return (adrs & ~(TREE_MASK << TREE_SHIFT)) | (tree << TREE_SHIFT);
    }

    function setTypeAndClear(uint256 adrs, uint256 addressType) internal pure returns (uint256) {
        return (adrs >> TREE_SHIFT << TREE_SHIFT) | (addressType << TYPE_SHIFT);
    }

    function setKeyPairAddress(uint256 adrs, uint256 keyPair) internal pure returns (uint256) {
        return (adrs & ~(WORD_MASK << KEY_PAIR_SHIFT)) | (keyPair << KEY_PAIR_SHIFT);
    }

    function getKeyPairAddress(uint256 adrs) internal pure returns (uint256) {
        return (adrs >> KEY_PAIR_SHIFT) & WORD_MASK;
    }

    function setChainAddress(uint256 adrs, uint256 chainAddress) internal pure returns (uint256) {
        return (adrs & ~(WORD_MASK << CHAIN_SHIFT)) | (chainAddress << CHAIN_SHIFT);
    }

    function setTreeHeight(uint256 adrs, uint256 height) internal pure returns (uint256) {
        return setChainAddress(adrs, height);
    }

    function setHashAddress(uint256 adrs, uint256 hashAddress) internal pure returns (uint256) {
        return (adrs & ~WORD_MASK) | hashAddress;
    }

    function setTreeIndex(uint256 adrs, uint256 index) internal pure returns (uint256) {
        return setHashAddress(adrs, index);
    }

    function getTreeIndex(uint256 adrs) internal pure returns (uint256) {
        return adrs & WORD_MASK;
    }

    /// ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (section 11.2).
    function compress(uint256 adrs) internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint8(adrs >> LAYER_SHIFT), uint64(adrs >> TREE_SHIFT), uint8(adrs >> TYPE_SHIFT), uint96(adrs)
        );
    }

    // ---------------------------------------------------------------- byte helpers

    function slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory out) {
        require(start + length <= data.length);
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = data[start + i];
        }
    }

    /// Algorithm 1, toInt: big-endian.
    function toInt(bytes memory x) internal pure returns (uint256 total) {
        require(x.length <= 32);
        for (uint256 i = 0; i < x.length; i++) {
            total = (total << 8) + uint8(x[i]);
        }
    }

    /// Algorithm 2, toByte: big-endian, n bytes.
    function toByte(uint256 x, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[n - 1 - i] = bytes1(uint8(x >> (8 * i)));
        }
    }

    function ceilDiv(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x + y - 1) / y;
    }
}
