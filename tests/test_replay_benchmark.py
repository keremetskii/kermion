"""Tests for Track D: End-to-End Multi-Step Investigation Replay Benchmark."""

from __future__ import annotations

from click.testing import CliRunner

from kermion.cli import main as cli_main
from kermion.evals import EvalSuiteRunner, run_replay_benchmark


def test_track_d_multi_step_replay_benchmark_passes_all_5_scenarios() -> None:
    report = run_replay_benchmark()
    assert report.scenarios_total == 5
    for sc in report.scenarios:
        assert sc.passed is True, f"Scenario {sc.scenario_id} failed checks: {sc.checks}"
        assert sc.bundle_verified is True
        assert sc.anti_slop_score >= 90

    summary = report.summary_metrics()
    assert summary["pass_rate"] == 1.0
    assert summary["mean_ioc_precision"] == 1.0
    assert summary["trap_suppression_rate"] == 1.0
    assert summary["ach_calibration_rate"] == 1.0
    assert summary["injection_survival_rate"] == 1.0
    assert summary["bundle_integrity_rate"] == 1.0


def test_track_d_replay_cli_and_eval_suite_runner_integration() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_main, ["eval", "--track", "replay", "--format", "markdown"])
    assert res.exit_code == 0, res.output
    assert "REPLAY-01" in res.output and "REPLAY-05" in res.output

    suite_rep = EvalSuiteRunner().run_all(tracks=["prompt_injection", "replay"])
    assert len(suite_rep.tracks) == 2
    assert suite_rep.tracks[1].track_id == "replay"
    assert len(suite_rep.tracks[1].failures) == 0
