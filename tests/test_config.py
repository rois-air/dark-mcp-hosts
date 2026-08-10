import pytest

from darkhosts import config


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
