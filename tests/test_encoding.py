"""Console/output encoding hardening fixtures (cp866 / cp1251 / UTF-8 / CLIXML)."""

from __future__ import annotations

import pytest

from winrdp_mcp import ps
from winrdp_mcp.transports import LocalTransport

RU_PATH = r"C:\Пользователи\Иван\Отчёт.txt"
RU_IPCONFIG = "Основной шлюз: 192.168.1.1"
RU_SENTENCE = "Ошибка: файл не найден"


@pytest.mark.parametrize("encoding", ["utf-8", "cp866", "cp1251"])
@pytest.mark.parametrize("text", [RU_PATH, RU_IPCONFIG, RU_SENTENCE])
def test_decode_console_detects_common_russian_codepages(encoding, text):
    raw = text.encode(encoding)
    assert ps.decode_console(raw) == text
    assert ps.decode_console(raw, "auto") == text


def test_decode_console_utf16_bom_and_utf8_bom():
    assert ps.decode_console(b"\xff\xfe" + "Привет".encode("utf-16-le")) == "Привет"
    assert ps.decode_console(b"\xfe\xff" + "Привет".encode("utf-16-be")) == "Привет"
    assert ps.decode_console(b"\xef\xbb\xbf" + "Привет".encode("utf-8")) == "Привет"


def test_decode_console_explicit_override_wins(monkeypatch):
    raw = "привет".encode("cp1251")
    assert ps.decode_console(raw, "cp1251") == "привет"
    # An explicit override is honored even if it is the "wrong" codec for the bytes.
    assert ps.decode_console(raw, "cp866") == raw.decode("cp866", "replace")
    monkeypatch.setenv("WINRDP_CONSOLE_ENCODING", "cp866")
    assert ps.decode_console("привет".encode("cp866")) == "привет"


def test_decode_console_fallback_callable_is_lazy_for_utf8():
    calls = []

    def detect():
        calls.append(1)
        return "cp1251"

    assert ps.decode_console("Привет".encode("utf-8"), fallback_encoding=detect) == "Привет"
    assert calls == []
    assert ps.decode_console("Привет".encode("cp1251"), fallback_encoding=detect) == "Привет"
    assert calls == [1]


def test_decode_console_env_fallback_and_never_raises(monkeypatch):
    monkeypatch.setenv("WINRDP_CONSOLE_ENCODING_FALLBACKS", "cp1251, cp866")
    assert ps.decode_console("Привет".encode("cp1251")) == "Привет"
    assert isinstance(ps.decode_console(b"\xff\xfe\x80", "auto"), str)
    assert isinstance(ps.decode_console(b"\x80\x81\x82\xff"), str)
    assert isinstance(ps.decode_console(b"abc", "no-such-codec"), str)


def test_local_oem_encoding_is_known_codec():
    enc = ps.local_oem_encoding()
    assert enc == "" or enc.replace("_", "-").lower() not in ("", "utf-8", "utf8")
    if enc:
        assert "x".encode(enc) == b"x"


def test_local_transport_does_not_decode_binary_transfers(tmp_path):
    payload = b"\x00\xff\xfe\x80\x81BOM\xef\xbb\xbf" + bytes(range(256))
    path = tmp_path / "input.bin"
    t = LocalTransport()
    t.upload(payload, str(path))
    got = t.download(str(path))
    assert isinstance(got, bytes)
    assert got == payload


def test_clixml_stderr_and_information_preserve_russian():
    stderr = (
        "#< CLIXML\n"
        '<Objs><S S="Error">Ошибка_x000D__x000A_</S>'
        '<Obj S="information"><ToString>Привет из Write-Host</ToString></Obj></Objs>'
    )
    out, err = ps.split_ps_streams("", stderr)
    assert "Привет из Write-Host" in out
    assert "Ошибка" in err
    assert "_x000D_" not in err
    assert "Write-Host" not in err


def test_parse_json_handles_russian_and_malformed():
    encoded = '{"путь":"C:\\\\Отчёт.txt"}'
    payload = ps.parse_json(f"noise\n{ps.BEGIN}\n{encoded}\n{ps.END}\n")
    assert payload["путь"] == r"C:\Отчёт.txt"
    with pytest.raises(ValueError):
        ps.parse_json("nothing here")
    with pytest.raises(ValueError):
        ps.parse_json(f"{ps.BEGIN}\n{{broken\n{ps.END}")
