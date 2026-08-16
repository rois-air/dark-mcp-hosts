import importlib
import os

import pytest

from darkhosts import config


def test_run_dir_env_redirects_every_stage_file_away_from_the_census(tmp_path):
    """A live partial run (a smoke test over a few harvested names) must not be
    able to write into data/ - that is how a census was lost once already
    (see the comment at cli.py's dry-run branch).
    """
    os.environ["DARKHOSTS_RUN_DIR"] = str(tmp_path)
    try:
        reloaded = importlib.reload(config)
        assert reloaded.DATA_DIR == str(tmp_path)
        assert reloaded.OUT_DIR == str(tmp_path)
        for path in reloaded.STAGE_FILES.values():
            assert path.startswith(str(tmp_path)), path
        assert reloaded.SEED_STATS_FILE.startswith(str(tmp_path))
    finally:
        del os.environ["DARKHOSTS_RUN_DIR"]
        importlib.reload(config)
    assert config.DATA_DIR.endswith("/data")


def test_no_default_contact_or_user_agent_exists():
    """A default contact address would be a bypass of the --contact precondition:
    stages could identify this research with an address nobody reads.
    """
    assert not hasattr(config, "CONTACT_EMAIL")
    assert not hasattr(config, "USER_AGENT")


def test_user_agent_for_identifies_research_without_leaking_contact():
    ua = config.user_agent_for("team@example.org")
    assert "research" in ua
    # The contact address must NOT ride along in the header (privacy).
    assert "team@example.org" not in ua
    assert "@" not in ua


@pytest.mark.parametrize("bad", [None, "", "nobody", "  "])
def test_user_agent_for_rejects_unreachable_contact(bad):
    with pytest.raises(ValueError):
        config.user_agent_for(bad)


def test_stage_files_map_covers_all_six_stages():
    assert set(config.STAGE_FILES) == {"01", "02", "03", "04", "05", "06"}
    assert config.STAGE_FILES["02"].endswith("02_captures.jsonl")
    assert config.STAGE_FILES["06"].endswith("candidates.json")


@pytest.mark.parametrize("count,credits", [(0, 0), (1, 1), (100, 1), (101, 2), (2298, 23), (80000, 800)])
def test_shodan_download_credit_cost_is_ceil_results_over_100(count, credits):
    # T20: a new query must be sized against this BEFORE `shodan download`
    # runs - the 2,298-record seed cost ~23 credits, an 80,000-result pull
    # would cost ~800 of a Membership's 100/month.
    assert config.shodan_download_credit_cost(count) == credits
