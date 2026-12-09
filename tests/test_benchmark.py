from benchmark.harness import score_corpus


def test_labeled_corpus_is_exact():
    summary = score_corpus()
    assert summary["negative_hits"] == []
    assert summary["suppressed_misses"] == []
    assert summary["product"]["missed"] == []
    assert summary["product"]["extras"] == []
    assert summary["product"]["recall"] == 1
    assert summary["product"]["precision"] == 1
