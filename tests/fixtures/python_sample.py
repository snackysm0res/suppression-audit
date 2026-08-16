import subprocess


def run(cmd):
    subprocess.call(cmd, shell=True)  # nosec B602 - JIRA-123 approved by security team
    x = 1  # noqa: E731
    y = 2  # noqa
    z = eval("1+1")  # nosec
    from foo import bar  # pylint: disable=unused-import
    result = some_untyped_call()  # type: ignore[no-any-return]
    return x, y, z, bar, result
