"""Trust (reputation) scores for agents  -  Phase 4, step 1.

Spec, section 5: for each agent i keep a reliability value T_i(t) in [0, 1],
updated from previous VERIFIED claims.

Rule used here (Beta reputation, easy to explain):

    T_i = (confirmed_i + 1) / (confirmed_i + rejected_i + 2)

- a new agent starts at 0.5 (we know nothing about it);
- each claim the validator CONFIRMS pushes T_i up;
- each claim the validator REJECTS pushes T_i down;
- 'uncertain' verdicts are ignored: they say nothing about the agent.
The +1 / +2 keep the score away from 0 and 1 after only a few claims.
"""


class TrustTracker:
    def __init__(self):
        self.confirmed = {}   # agent name -> number of confirmed claims
        self.rejected = {}    # agent name -> number of rejected claims
        self.history = []     # (agent, verdict, new score): for logs / experiments
        self.seen = set()     # every agent that made a claim, even an uncertain one

    def score(self, agent: str) -> float:
        c = self.confirmed.get(agent, 0)
        r = self.rejected.get(agent, 0)
        return (c + 1) / (c + r + 2)

    def update(self, agent: str, verdict: str) -> float:
        """Record the verified outcome of one claim made by `agent`."""
        self.seen.add(agent)
        if verdict == "confirmed":
            self.confirmed[agent] = self.confirmed.get(agent, 0) + 1
        elif verdict == "rejected":
            self.rejected[agent] = self.rejected.get(agent, 0) + 1
        # 'uncertain' (or anything else): no change
        new = self.score(agent)
        self.history.append((agent, verdict, round(new, 3)))
        return new

    def all_scores(self) -> dict:
        return {a: round(self.score(a), 3) for a in sorted(self.seen)}


if __name__ == "__main__":
    # Tiny demo: an honest agent and a hallucinating one.
    t = TrustTracker()
    print("new agent:", t.score("web"))
    for v in ["confirmed", "confirmed", "uncertain", "confirmed"]:
        print(f"web      {v:<10} -> {t.update('web', v):.3f}")
    for v in ["rejected", "rejected", "confirmed", "rejected"]:
        print(f"liar_web {v:<10} -> {t.update('liar_web', v):.3f}")
    print("final:", t.all_scores())
