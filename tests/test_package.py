import tamper_evident_audit


def test_version_is_a_string():
    assert isinstance(tamper_evident_audit.__version__, str)
    assert tamper_evident_audit.__version__
