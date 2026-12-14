# YARA fixture runner image. Base and library versions are pinned so a rule that
# passes here compiles and matches the same way on every run.
#   docker build -t cyfar-detections-yara tests/yara
#   docker run --rm -v "$PWD:/repo:ro" cyfar-detections-yara
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN pip install --no-cache-dir yara-python==4.5.4 pyyaml==6.0.4

ENV RULES_ROOT=/repo
ENTRYPOINT ["python3", "/repo/tests/yara/yara_validate.py"]
