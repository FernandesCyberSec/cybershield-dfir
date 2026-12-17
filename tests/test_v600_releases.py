"""v6.0: GitHub keeps two versions. The release workflow deletes older releases and version tags once the new one is
published, and only when the tag being released is the newest version."""
import os

WF = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "release.yml")


def test_release_workflow_keeps_the_two_newest_versions():
    wf = open(WF).read()
    step = wf.split("- name: Keep only the two newest versions", 1)[1]
    assert 'keep=("${rels[@]:0:2}")' in step and 'for t in "${rels[@]:2}"' in step
    assert "holds the newest content pack" in step and 'keep+=("${pack%%|*}")' in step
    assert "--cleanup-tag" in step and "select((.isDraft or .isPrerelease) | not)" in step
    assert '[ "$newest" != "$GITHUB_REF_NAME" ]' in step                 # an old tag re-run never prunes newer ones
    assert wf.index("Attach to the GitHub release") < wf.index("Keep only the two newest versions")
    assert "contents: write" in wf.split("jobs:", 1)[1]


def test_every_action_is_pinned_by_commit_sha():
    import glob
    import re
    for wf in glob.glob(os.path.join(os.path.dirname(WF), "*.yml")):
        for line in open(wf):
            m = re.search(r"uses:\s*(\S+)", line)
            if m:
                assert re.search(r"@[0-9a-f]{40}\s+# v\d", line), f"{os.path.basename(wf)}: {line.strip()} is not pinned"
