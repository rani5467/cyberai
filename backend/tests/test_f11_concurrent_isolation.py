"""F-11 regression: mission context must be task-scoped.

The executor's mission target used to live in a module global that every
run_mission call overwrote at start. Concurrent missions (the registry is
per-user, so parallelism is routine) cross-wrote it — a mission could be
scope-verified against ANOTHER mission's target.
"""

import asyncio

from app.nexus import executor


class TestMissionContextIsolation:
    def test_concurrent_tasks_see_own_target(self):
        seen = {}

        async def worker(name, target, hold):
            executor.set_mission_target(target)
            await asyncio.sleep(0.05)          # other worker sets its target
            seen[name] = (executor.get_mission_target(), hold)
            await asyncio.sleep(0.05)

        async def main():
            await asyncio.gather(
                worker("A", "http://10.0.0.11:3000/", "holdA"),
                worker("B", "http://172.16.5.20:8080/", "holdB"),
            )

        asyncio.run(main())
        assert seen["A"][0] == "http://10.0.0.11:3000/"
        assert seen["B"][0] == "http://172.16.5.20:8080/"

    def test_target_survives_awaits_within_task(self):
        async def main():
            executor.set_mission_target("http://x:1/")
            await asyncio.sleep(0.01)
            return executor.get_mission_target()
        assert asyncio.run(main()) == "http://x:1/"

    def test_default_is_none(self):
        async def fresh():
            # new thread/task without any set call in ITS context inherits
            # the context COPY — asyncio.run starts a fresh context
            return executor.get_mission_target()
        assert asyncio.run(fresh()) is None

    def test_run_mission_sets_scope_for_its_own_task_only(self):
        """End-to-end shape of the original defect: two concurrent missions,
        each sampling the executor-visible target mid-flight."""
        from app.nexus import planner as P
        from app.nexus.models import MissionState

        observed = []

        class FP:
            def __init__(self, callback=None):
                pass

            async def create_initial_plan(self, goal, target, **kwargs):
                await asyncio.sleep(0.1)       # both missions now in flight
                observed.append((target, executor.get_mission_target()))
                return MissionState(goal=goal, target=target, status="failed")

        orig = P.Planner
        P.Planner = FP

        async def one(goal, target):
            try:
                from app.nexus.planner import run_mission
                await run_mission(goal=goal, target=target, initial_state=None)
            except Exception:
                pass

        async def main():
            await asyncio.gather(
                one("mission-A", "http://10.0.0.11:3000/"),
                one("mission-B", "http://172.16.5.20:8080/"),
            )

        try:
            asyncio.run(main())
        finally:
            P.Planner = orig

        assert len(observed) == 2
        for want, got in observed:
            assert want in str(got), f"mission scoped to {want} saw {got!r}"
