"""Run Netunnel's shipped trusted fixture browser acceptance with the literal deployment bridge."""
import pathlib,sys
repo=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo/'quick'))
import test_browser_h2_smoke as fixture
from qa_edge import run_edge
def uds(binary,d,ask_port,relay_port,ingress,**kwargs):
 assert kwargs.get('fixture') is None, 'fixture bypasses are not tested'
 return run_edge(repo,binary,d,ask_port,relay_port,ingress)
fixture.run_caddy=uds
fixture.main()
