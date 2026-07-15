---
name: Pull request
about: Submit a contribution to this project
title: ''
labels: ''
assignees: ''

---

**Description of the change**
A clear and concise description of what the change does.

**Type of change**
- [ ] Bug fix
- [ ] New feature
- [ ] Documentation update
- [ ] Refactoring / code cleanup

**Checklist**
- [ ] Code is formatted with Black (`poetry run black sophosfirewall_python/`)
- [ ] Pylint passes (`poetry run pylint sophosfirewall_python/firewallapi.py`)
- [ ] Unit tests pass (`poetry run pytest sophosfirewall_python/tests/unittests.py`)
- [ ] Bandit passes (`poetry run bandit sophosfirewall_python/firewallapi.py`)
- [ ] New functionality includes appropriate tests (success and failure cases)
- [ ] Docstrings are updated for any new/changed public methods

**Testing performed**
Describe what testing you performed to verify the change works correctly.

**Additional context**
Add any other context about the pull request here.
