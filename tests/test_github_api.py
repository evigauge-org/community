from scripts.advisory.github_api import GitHubAPI
from scripts.advisory.publishers import RecordingPublisher, GitHubPublisher


def test_find_discussion_category_id_is_emoji_and_case_tolerant():
    cats = {"data": {"repository": {"discussionCategories": {"nodes": [
        {"id": "C_ANN", "name": "Announcements"},
        {"id": "C_SEC", "name": "🔐 Security Advisories"},
        {"id": "C_RES", "name": "🧰 Resources & Tools"},
    ]}}}}

    def http(method, url, headers=None, body=None):
        return cats

    api = GitHubAPI("evigauge-org/community", token="t", http=http)
    assert api.find_discussion_category_id("Security Advisories") == "C_SEC"   # emoji ignored
    assert api.find_discussion_category_id("resources & tools") == "C_RES"     # case ignored
    assert api.find_discussion_category_id("Nonexistent") is None


def recorder(responses):
    """Fake http that records every request and returns queued responses in order."""
    reqs = []

    def http(method, url, headers=None, body=None):
        reqs.append({"method": method, "url": url, "headers": headers, "body": body})
        return responses[len(reqs) - 1]

    http.reqs = reqs
    return http


def test_create_issue_posts_rest_with_labels():
    http = recorder([{"number": 7, "html_url": "https://github.com/evigauge-org/community/issues/7"}])
    api = GitHubAPI("evigauge-org/community", token="t", http=http)
    out = api.create_issue("T", "B", ["advisory-proposal", "needs-triage"])
    assert out["number"] == 7
    r = http.reqs[0]
    assert r["method"] == "POST" and r["url"].endswith("/repos/evigauge-org/community/issues")
    assert r["body"]["labels"] == ["advisory-proposal", "needs-triage"]


def test_create_discussion_uses_graphql_with_category():
    repo_resp = {"data": {"repository": {"id": "REPO_NODE"}}}
    disc_resp = {"data": {"createDiscussion": {"discussion": {"url": "https://d/1", "number": 1}}}}
    http = recorder([repo_resp, disc_resp])
    api = GitHubAPI("evigauge-org/community", token="t", http=http)
    out = api.create_discussion("CAT_ID", "Title", "Body")
    assert out["url"] == "https://d/1"
    # second call is the mutation and carries the category + resolved repo id
    mut = http.reqs[1]["body"]
    assert mut["variables"]["categoryId"] == "CAT_ID"
    assert mut["variables"]["repositoryId"] == "REPO_NODE"


def test_recording_publisher_makes_no_network_calls():
    pub = RecordingPublisher()
    a = pub.open_proposal("t", "b", ["advisory-proposal"])
    b = pub.publish("t", "b")
    assert a["dry_run"] and b["dry_run"]
    assert len(pub.proposals) == 1 and len(pub.published) == 1


def test_github_publisher_delegates_to_api():
    http = recorder([
        {"number": 9, "html_url": "u"},                                   # create_issue
        {"data": {"repository": {"id": "RID"}}},                          # repo_id
        {"data": {"createDiscussion": {"discussion": {"url": "du", "number": 2}}}},  # mutation
    ])
    api = GitHubAPI("evigauge-org/community", token="t", http=http)
    pub = GitHubPublisher(api, category_id="CAT_ID")
    assert pub.open_proposal("t", "b", ["advisory-proposal"])["number"] == 9
    assert pub.publish("t", "b")["url"] == "du"
