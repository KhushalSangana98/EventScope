import json
import pytest
from eventscope import custom_rules as c
from eventscope.demo import demo_events
from tests.test_eventscope import ev, fail

def test_examples():
    for r in c.EXAMPLES.values(): assert c.validate(r) == r
    ks=[ev(i,4769,TargetUserName="bob",ServiceName=f"svc{i}",TicketEncryptionType="0x17") for i in range(5)]
    k=c.make("Kerb","High","T1558.003",[4769],conditions=[("TicketEncryptionType","equals","0x17"),("ServiceName","does not end with","$")],threshold=5,group_by="User",distinct="ServiceName")
    assert len(c.run(k,ks))==1 and not c.run(k,ks[:4])
    same=[ev(i,4769,TargetUserName="bob",ServiceName="svc",TicketEncryptionType="0x17") for i in range(9)]
    assert not c.run(k,same)
    assert not c.run(k,[ev(i,4769,TargetUserName="bob",ServiceName=f"pc{i}$",TicketEncryptionType="0x17") for i in range(9)])

def test_operators():
    e=ev(0,4688,CommandLine="WhoAmI /all")
    for op,v,want in [("contains","whoami",1),("does not contain","whoami",0),("equals","whoami",0),("does not equal","x",1),
        ("starts with","WHO",1),("does not start with","who",0),("ends with","/ALL",1),("does not end with","/all",0)]:
        assert c.condition_met(e,["CommandLine",op,v])==bool(want),op
    assert c.condition_met(e,["Any field","contains","whoami"]) and not c.condition_met(e,["Missing","contains","none"])

def test_threshold_and_any():
    r=c.make("Many fails","High","T1110",[4625],threshold=5,group_by="Source")
    assert not c.run(r,[fail(i) for i in range(4)]) and len(c.run(r,[fail(i) for i in range(5)]))==1
    assert not c.run(r,[fail(i*700) for i in range(9)])

@pytest.mark.parametrize("bad",[{}, [], {"name":"abc"}, dict(c.EXAMPLES["Account lockout"],name="[x](http://a)"),
    dict(c.EXAMPLES["Account lockout"],technique="1110"),dict(c.EXAMPLES["Account lockout"],event_ids=["x"]),
    dict(c.EXAMPLES["Account lockout"],conditions=[["a","regex","b"]]),dict(c.EXAMPLES["Account lockout"],severity=["x"]),dict(c.EXAMPLES["Account lockout"],group_by=["x"])])
def test_bad(bad):
    with pytest.raises(ValueError): c.validate(bad)

def test_file():
    assert len(c.read_file(json.dumps(list(c.EXAMPLES.values())).encode()))==3
    with pytest.raises(ValueError): c.read_file(b"{")
