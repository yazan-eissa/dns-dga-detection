from sniffer import TransactionTracker


def pkt(ts, response, txid=1, qname="abc.life", rcode="NOERROR", answers=None):
    client, server = ("10.0.0.15", 51000), ("8.8.8.8", 53)
    src, dst = (server, client) if response else (client, server)
    return {"ts": ts, "is_response": response, "txid": txid, "src": src[0], "dst": dst[0],
            "sport": src[1], "dport": dst[1], "qname": qname, "qtype": "A",
            "rcode": rcode, "answers": answers or []}


def test_query_and_response_are_paired():
    tracker = TransactionTracker()
    assert tracker.add(pkt(100.0, False)) == []
    events = tracker.add(pkt(100.2, True, rcode="NXDOMAIN"))
    assert len(events) == 1
    ev = events[0]
    assert ev.client_ip == "10.0.0.15" and ev.server_ip == "8.8.8.8"
    assert ev.rcode == "NXDOMAIN" and ev.ts == 100.0


def test_answers_are_kept():
    tracker = TransactionTracker()
    tracker.add(pkt(1.0, False, txid=7))
    ev = tracker.add(pkt(1.1, True, txid=7, answers=["203.0.113.5"]))[0]
    assert ev.answers == ["203.0.113.5"]


def test_unanswered_query_times_out():
    tracker = TransactionTracker(timeout=5)
    tracker.add(pkt(1.0, False, txid=9, qname="lost.life"))
    events = tracker.add(pkt(10.0, False, txid=10, qname="other.life"))
    assert [e.rcode for e in events] == ["NO_RESPONSE"] and events[0].domain == "lost.life"
