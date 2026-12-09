#!/usr/bin/env python3
"""Internal public-smoke one-grant ceiling, tested without network access."""
import os
from unittest.mock import patch

from client import LeaseGone
from publish import main,supervise

class Clock:
    now=0
    def __call__(self):return self.now
    def sleep(self,seconds):self.now+=seconds

class Broker:
    port=10443
    zone="example.test"
    def __init__(self,error=None):
        self.error=error
        self.attempts=0
    def enrollment(self,**kwargs):
        self.attempts+=1
        if self.error:raise self.error
        return "qt-one","a"*43,None,"https://qt-one.example.test:10443/"
    def close(self):pass

def suite():
    clock=Clock();log=[]
    ambiguous=Broker(ConnectionResetError("ambiguous enrollment response"))
    def no_poll(*args,**kwargs):raise AssertionError("unexpected polling")
    assert supervise(ambiguous,3300,"one",None,clock=clock,sleep=clock.sleep,
                     drive=no_poll,report=log.append,one_enrollment=True)==1
    assert ambiguous.attempts==1 and len(log)==1 and "not resubmitting" in log[0] and clock()==0

    b=Broker(); log=[]; seen=[]; announced=[]
    def drive(ctl,local,route,token,ttl,*,absolute_deadline,reconnect,on_poll):
        seen.append((clock(),route,token))
        on_poll()
        if len(seen)==1:raise ConnectionResetError("same active lease")
        raise LeaseGone("gone")
    assert supervise(b,3300,"one",None,clock=clock,sleep=clock.sleep,drive=drive,
                     probe=lambda *_:True,announce=announced.append,report=log.append,one_enrollment=True)==1
    assert b.attempts==1 and len(seen)==2 and seen[1][0]-seen[0][0]==5
    assert seen[0][1:]==seen[1][1:] and len(announced)==1
    assert "Retrying in 5 seconds" in log[0] and "not requesting a new URL" in log[1]

    for value,expected in (("1",True),("0",False),("yes",False)):
        with patch.dict(os.environ,{"NETUNNEL_QUICK_NO_REENROLL":value}), \
             patch("publish.supervise",return_value=0) as launch,patch("publish.for_relay",return_value="a"*43),patch("sys.stderr"):
            assert main(["-s","relay.example.test","-p","3300"])==0
            assert launch.call_args.kwargs["one_enrollment"] is expected
    print("PASS one enrollment attempt after ambiguous failure or 410, same-token retry at 5s, exact opt-in env; no networking.")
if __name__=="__main__":suite()
