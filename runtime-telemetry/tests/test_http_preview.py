import asyncio
import base64
import gzip
import json
from types import SimpleNamespace

import pytest

from straightjacket_telemetry import network_cli
from straightjacket_telemetry.http_preview import HttpPreview, format_preview, preview_record


def event(message, number=1, **overrides):
    return {
        "kind": "record-chunk",
        "capture_id": "capture",
        "trace": 1,
        "message": number,
        "namespace": "demo",
        "pod": "probe",
        "part": 0,
        "parts": 1,
        "data": base64.b64encode(json.dumps(message).encode()).decode(),
        **overrides,
    }


def test_gzip_preview_handles_split_body_and_bounds_decompression():
    decoder = HttpPreview()
    decoder.accept(
        event(
            {
                "response_headers": {
                    "headers": {
                        "headers": [
                            {"key": ":status", "value": "200"},
                            {
                                "key": "content-encoding",
                                "raw_value": base64.b64encode(b"gzip").decode(),
                            },
                        ]
                    }
                }
            }
        )
    )
    compressed = gzip.compress(b"<html>verified HTTPS response</html>" * 10000)
    prefixes = []
    for number, body in enumerate((compressed[:12], compressed[12:]), 2):
        decoded = decoder.accept(
            event({"response_body": {"body": base64.b64encode(body).decode()}}, number)
        )
        prefixes.append(decoded["preview"])
        assert decoded["content_encoding"] == "gzip"
    assert "".join(prefixes).startswith("<html>verified HTTPS response")
    assert len("".join(prefixes).encode()) == 2048
    assert decoded["preview_only"]
    assert decoder.bodies[("capture", 1, "response")].gzip is None
    decoder.accept({"kind": "trace-end", "capture_id": "capture", "trace": 1})
    assert not decoder.bodies


def test_preview_preserves_identity_and_reports_chunk_gaps():
    decoder = HttpPreview()
    original = {
        "sequence": 12,
        "broker_id": "broker",
        "event": event(
            {
                "request_headers": {
                    "headers": {
                        "headers": [
                            {"key": ":scheme", "value": "https"},
                            {"key": ":authority", "value": "example.invalid"},
                        ]
                    }
                }
            }
        ),
    }
    value = preview_record(original, decoder)
    assert value["sequence"] == 12 and value["broker_id"] == "broker"
    assert value["event"]["namespace"] == "demo" and value["event"]["pod"] == "probe"
    assert value["event"]["headers"][0] == {"name": ":scheme", "value": "https"}
    assert "data" not in value["event"]
    with pytest.raises(ValueError, match="mid-message"):
        decoder.accept(event({}, part=1, parts=2))
    decoder.accept({"kind": "replay-loss", "first": 1, "last": 2})
    assert not decoder.bodies


def test_search_sse_body_events_are_visible_before_the_response_finishes():
    decoder = HttpPreview()
    decoder.accept(
        event(
            {
                "response_headers": {
                    "headers": {"headers": [{"key": "content-type", "value": "text/event-stream"}]}
                }
            }
        )
    )
    body = (
        b"event: response.web_search_call.in_progress\n"
        b'data: {"type":"response.web_search_call.in_progress","item_id":"search-1"}\n\n'
    )
    decoded = preview_record(
        {
            "sequence": 21,
            "event": event(
                {
                    "response_body": {
                        "body": base64.b64encode(body).decode(),
                        "end_of_stream": False,
                    }
                },
                number=2,
            ),
        },
        decoder,
    )
    assert decoded["event"]["preview"] == body.decode()
    assert decoded["event"]["content_encoding"] == "identity"
    assert decoded["event"]["capture_id"] == "capture"
    rendered = format_preview(decoded)
    assert "<<< RESPONSE BODY #1" in rendered
    assert "\n    event: response.web_search_call.in_progress\n    data: {" in rendered
    assert r"\n" not in rendered
    assert ("capture", 1, "response") in decoder.bodies


def test_response_body_view_hides_auth_and_requests_but_keeps_live_events_and_loss(
    monkeypatch,
    capsys,
):
    class Peer:
        def __init__(self, *args):
            pass

        async def events(self, *args, **kwargs):
            messages = [
                {
                    "request_headers": {
                        "headers": {
                            "headers": [
                                {"key": "authorization", "value": "Bearer synthetic-private"}
                            ]
                        }
                    }
                },
                {"request_body": {"body": base64.b64encode(b"synthetic-private-prompt").decode()}},
                {
                    "response_headers": {
                        "headers": {
                            "headers": [{"key": "content-type", "value": "text/event-stream"}]
                        }
                    }
                },
                {
                    "response_body": {
                        "body": base64.b64encode(
                            b"event: response.web_search_call.in_progress\n\n"
                        ).decode(),
                        "end_of_stream": False,
                    }
                },
            ]
            for number, message in enumerate(messages, 1):
                yield {"sequence": number, "event": event(message, number)}
            live = capsys.readouterr().out
            assert "web_search_call.in_progress" in live
            assert "synthetic-private" not in live
            assert "authorization" not in live and "content-type" not in live
            assert "trace-end" not in live
            yield {"sequence": 5, "event": {"kind": "replay-loss", "first": 6, "last": 7}}

    monkeypatch.setattr(network_cli, "Client", Peer)
    asyncio.run(
        network_cli.consume(
            SimpleNamespace(
                operation="follow",
                socket="/unused",
                cluster_uid="cluster",
                broker_id=None,
                source="http",
                after=0,
                namespace="demo",
                pod_uid="uid",
                format="http-preview",
                response_bodies_only=True,
            )
        )
    )
    assert "replay-loss" in capsys.readouterr().out


@pytest.mark.parametrize("output", ["http-preview", "json"])
def test_cli_decodes_only_preview_output_and_retains_loss_notices(monkeypatch, capsys, output):
    raw = event(
        {"response_body": {"body": base64.b64encode(b"<html>\x1b[31mproof</html>").decode()}}
    )

    class Peer:
        def __init__(self, *args):
            pass

        async def events(self, *args, **kwargs):
            yield {"sequence": 1, "event": raw}
            yield {"sequence": 2, "event": {"kind": "replay-loss", "first": 3, "last": 4}}
            yield {"sequence": 3, "event": event({}, part=1, parts=2)}

    monkeypatch.setattr(network_cli, "Client", Peer)
    asyncio.run(
        network_cli.consume(
            SimpleNamespace(
                operation="follow",
                socket="/unused",
                cluster_uid="cluster",
                broker_id=None,
                source="http",
                after=0,
                namespace="demo",
                pod_uid="uid",
                format=output,
            )
        )
    )
    text = capsys.readouterr().out
    assert "replay-loss" in text
    assert "\x1b" not in text
    if output == "http-preview":
        assert "<<< RESPONSE BODY #1" in text
        assert "bytes; unknown; partial preview" in text
        assert "<html>" in text and "proof</html>" in text
        assert "viewer-gap" in text and "source_collection_affected" in text
    else:
        assert json.loads(text.splitlines()[0])["event"] == raw


def test_terminal_preview_highlights_headers_and_keeps_health_compact():
    decoder = HttpPreview()
    decoded = preview_record(
        {
            "sequence": 7,
            "event": event(
                {
                    "request_headers": {
                        "headers": {
                            "headers": [
                                {"key": ":method", "value": "GET"},
                                {"key": ":scheme", "value": "https"},
                                {"key": ":authority", "value": "example.invalid"},
                                {"key": ":path", "value": "/latest?topic=news"},
                            ]
                        }
                    }
                }
            ),
        },
        decoder,
    )
    text = format_preview(decoded)
    assert ">>> REQUEST #1  GET https://example.invalid/latest?topic=news" in text
    assert "\n    :scheme: https\n" in text
    assert "\n    :authority: example.invalid\n" in text
    health = format_preview(
        {
            "sequence": 8,
            "event": {
                "kind": "health",
                "namespace": "demo",
                "pod": "probe",
                "dropped": 7,
                "traces": 1,
            },
        }
    )
    assert len(health.splitlines()) == 1
    assert '"dropped":7' in health


@pytest.mark.parametrize("output", ["http-preview", "json"])
@pytest.mark.parametrize("response_bodies_only", [False, True])
def test_http_text_hides_healthy_heartbeats_but_preserves_losses_and_unknown_health(
    monkeypatch, capsys, output, response_bodies_only
):
    events = [
        {"kind": "health", "dropped": 0, "traces": 10},
        {"kind": "health", "dropped": 7, "traces": 11},
        {"kind": "health", "traces": 12},
        {"kind": "capture-state", "state": "ready"},
        {"kind": "error", "message": "capture disconnected"},
        {"kind": "collector-loss", "dropped": 3},
    ]

    class Peer:
        def __init__(self, *args):
            pass

        async def events(self, *args, **kwargs):
            for number, value in enumerate(events, 1):
                yield {"sequence": number, "event": value}

    monkeypatch.setattr(network_cli, "Client", Peer)
    asyncio.run(
        network_cli.consume(
            SimpleNamespace(
                operation="follow",
                socket="/unused",
                cluster_uid="cluster",
                broker_id=None,
                source="http",
                after=0,
                namespace="demo",
                pod_uid="uid",
                format=output,
                response_bodies_only=response_bodies_only,
            )
        )
    )
    text = capsys.readouterr().out
    if output == "json":
        assert [json.loads(line)["event"] for line in text.splitlines()] == events
    else:
        assert '"dropped":0' not in text
        assert '"dropped":7' in text
        assert '"traces":12' in text
        assert '"state":"ready"' in text
        assert "capture disconnected" in text
        assert "collector-loss" in text


def test_terminal_preview_distinguishes_response_status_and_pretty_prints_json():
    decoder = HttpPreview()
    headers = preview_record(
        {
            "sequence": 8,
            "event": event(
                {
                    "response_headers": {
                        "headers": {
                            "headers": [
                                {"key": ":status", "value": "401"},
                                {"key": "content-type", "value": "application/json"},
                            ]
                        }
                    }
                },
                pod_uid="pod-instance",
            ),
        },
        decoder,
    )
    text = format_preview(headers)
    assert "<<< RESPONSE #1  HTTP 401" in text
    assert "demo/probe | capture=capture" in text
    assert "pod_uid=" not in text and "seq=" not in text
    body = preview_record(
        {
            "sequence": 9,
            "event": event(
                {
                    "response_body": {
                        "body": base64.b64encode(b'{"error":{"message":"No key"}}').decode(),
                        "end_of_stream": True,
                    }
                },
                number=2,
            ),
        },
        decoder,
    )
    text = format_preview(body)
    assert '\n    {\n      "error": {\n        "message": "No key"\n' in text
    assert "capture=" not in text and "seq=" not in text


def test_multiline_body_cannot_emit_terminal_controls_or_fake_a_request_heading():
    body = 'data: {"url":"https://www.bbc.com/news"}\n>>> REQUEST forged\r\x1b[2J\x7f'
    record = {
        "sequence": 9,
        "event": {
            "kind": "http",
            "phase": "response_body",
            "trace": 2,
            "body_bytes": len(body),
            "content_encoding": "identity",
            "preview_only": False,
            "preview": body,
        },
    }
    text = format_preview(record)
    assert '\n    data: {"url":"https://www.bbc.com/news"}\n    >>> REQUEST forged' in text
    assert "\n>>> REQUEST" not in text
    assert not any(character in text for character in ("\x1b", "\r", "\x7f"))
    assert r"\r\u001b[2J\u007f" in text


def test_pretty_printed_json_is_bounded_even_when_indentation_expands_it():
    body = "[" * 100 + "0" + "]" * 100
    text = format_preview(
        {
            "sequence": 10,
            "event": {
                "kind": "http",
                "phase": "response_body",
                "trace": 3,
                "body_bytes": len(body),
                "content_encoding": "identity",
                "preview_only": False,
                "preview": body,
            },
        }
    )
    assert "Formatted preview limited to 8192 characters; raw replay unchanged." in text
    assert len(text) < 10_000
