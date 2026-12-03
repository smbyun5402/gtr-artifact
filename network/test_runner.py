import collections
import unittest

import run


class PlanTests(unittest.TestCase):
    def test_paper_shape(self):
        plan = run.make_plan("paper",100,10)
        count = collections.Counter((x["cell"],x["stage"]) for x in plan)
        self.assertEqual(len(plan),3040)
        self.assertEqual(len({c for c,s in count if s=="main"}),28)
        self.assertEqual(len({c for c,s in count if s=="calibration"}),24)
        self.assertEqual({n for (c,s),n in count.items() if s=="main"},{100})
        self.assertEqual({n for (c,s),n in count.items() if s=="calibration"},{10})
        self.assertEqual({x["rtt_ms"] for x in plan},{100})
        self.assertEqual({x["loss_pct"] for x in plan if x["timer_150"]},{10,20,40})
        self.assertEqual({x["mode"] for x in plan if x["timer_150"]},{"dhe","ke"})
        self.assertEqual(plan,run.make_plan("paper",100,10))

    def test_smoke_never_shapes_network(self):
        p = run.make_plan("smoke",3,0)
        self.assertEqual(len(p),33)
        self.assertEqual(len({x["cell"] for x in p}),11)
        self.assertTrue(all(x["rtt_ms"]==x["loss_pct"]==0 for x in p))

    def test_gtr_udp_is_a_separate_profile(self):
        p = run.make_plan("gtr-udp",100,0)
        self.assertEqual(len(p),1200)
        self.assertEqual({x["protocol"] for x in p},{"gtr-udp","gtr-selective"})
        self.assertEqual(len({x["cell"] for x in p}),12)

    def test_success_denominator_and_nearest_rank(self):
        rows = []
        for n in range(20):
            rows.append(dict(cell="ok",stage="main",status="ok",elapsed_ms=n,
                             post_connect_ms=None,client_bytes=None,server_bytes=None))
        rows.append(dict(cell="ok",stage="main",status="fallback_full",elapsed_ms=None,
                         post_connect_ms=None,client_bytes=None,server_bytes=None))
        record, = run.summarize(rows)
        self.assertEqual((record["successes"],record["attempts"]),(20,21))
        self.assertEqual(record["elapsed_ms"],dict(median=9.5,p95_nearest_rank=18))


if __name__=="__main__":
    unittest.main()
