"""The one resolver answers the same shape for every subject, and its claims are stated.

Three guards compare a written number against a measurement, and a planted-fault case is only
decisive if the value it mutates to is absent from what that measurement states. The resolver is what
answers that, so the resolver itself has to be checked: every number a subject claims must appear
among the numbers the thing that measures it states, for every subject.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import claim_resolver as resolver  # noqa: E402


def answer(subject):
    """The subject's answer, or None when this checkout cannot run its measurement.

    None rather than SkipTest: one subject needing scapy must not silence the check for the other
    two, and a test that skips everything proves nothing about anything.
    """
    try:
        return resolver.resolve(resolver.ROOT, subject)
    except resolver.CannotDecide:
        return None


class EverySubjectAnswersOneShape(unittest.TestCase):
    def test_every_subject_returns_claims_and_states(self):
        for subject in resolver.SUBJECTS:
            got = answer(subject)
            if got is None:
                continue
            self.assertEqual(got["subject"], subject)
            self.assertTrue(got["claims"], subject)
            self.assertTrue(got["states"], subject)
            for claim in got["claims"]:
                self.assertEqual(set(claim), {"value", "where"}, subject)

    def test_every_claim_is_stated_by_the_measurement(self):
        for subject in resolver.SUBJECTS:
            got = answer(subject)
            if got is None:
                continue
            claims = {c["value"] for c in got["claims"]}
            states = {s["value"] for s in got["states"]}
            self.assertEqual(claims - states, set(),
                             "%s claims numbers nothing states: %s" % (subject, claims - states))

    def test_the_stated_numbers_exclude_the_values_the_cases_mutate_to(self):
        # 17 fixture captures, 8 industrial captures, 994 inspected bytes: each is what a planted
        # fault writes, and each must be absent from what the guard compares against or the case
        # passes whether or not the guard works.
        for subject, planted in (("fixtures", "17"), ("industrial", "8"), ("inspected", "994")):
            if answer(subject) is None:
                continue
            self.assertNotIn(planted, resolver.stated_numbers(resolver.ROOT, subject), subject)


if __name__ == "__main__":
    unittest.main()
