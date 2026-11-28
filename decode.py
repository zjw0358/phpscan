# -*- coding: UTF-8 -*-
"""安全的常量解码层：只解码字面量，绝不执行 PHP。

PHP 字符串本质是字节串，这里用 latin-1 做 bytes <-> str 无损往返，
避免解码出的 gzip/deflate 二进制被 UTF-8 解码器破坏。
"""
import base64
import codecs
import zlib

MAX_INPUT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 64 * 1024

DECODERS = frozenset({
    'chr', 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13', 'hex2bin',
})


def _inflate(raw: bytes, wbits: int):
    """带输出上限的解压，避免解压炸弹耗尽内存。"""
    obj = zlib.decompressobj(wbits)
    out = obj.decompress(raw, MAX_OUTPUT_BYTES + 1)
    if len(out) > MAX_OUTPUT_BYTES:
        return None
    return out


def decode_call(name: str, value: str):
    """解码一个已知函数对常量参数的调用；无法解码返回 None。

    只接受已经折叠成常量的 value——变量/外部输入绝不会到这里，
    因此不会把「运行时才知道的内容」误当成已还原的明文。
    """
    if not isinstance(name, str) or not isinstance(value, str):
        return None
    if not value or len(value) > MAX_INPUT_BYTES:
        return None
    name = name.lower()
    if name not in DECODERS:
        return None
    try:
        if name == 'chr':
            if not value.isdigit():
                return None
            code = int(value)
            return chr(code) if 0 <= code < 256 else None

        if name == 'str_rot13':
            out = codecs.encode(value, 'rot_13')
            return out if len(out) <= MAX_OUTPUT_BYTES else None

        raw = value.encode('latin-1')
        if name == 'base64_decode':
            out = base64.b64decode(value + '=' * (-len(value) % 4))
        elif name == 'gzinflate':
            out = _inflate(raw, -zlib.MAX_WBITS)
        elif name == 'gzuncompress':
            out = _inflate(raw, zlib.MAX_WBITS)
        elif name == 'hex2bin':
            out = bytes.fromhex(value.strip())
        else:
            return None

        if out is None or len(out) > MAX_OUTPUT_BYTES:
            return None
        return out.decode('latin-1')
    except Exception:
        return None
