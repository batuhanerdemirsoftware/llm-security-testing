# Optional plugin image: garak plus the few llmsec modules its runner needs (target file and
# authorization gate). Built only with the compose profile "plugins"; CPU-only torch.
# Exact pin, not hash-locked: see SECURITY.md, "Known gaps".
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu garak==0.18.0 \
 && useradd --uid 10001 --create-home app
COPY src/llmsec/__init__.py src/llmsec/target.py src/llmsec/authorization.py /opt/llmsec/llmsec/
COPY src/llmsec/plugins/__init__.py src/llmsec/plugins/garak_run.py /opt/llmsec/llmsec/plugins/
ENV PYTHONPATH=/opt/llmsec PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER app
WORKDIR /home/app
ENTRYPOINT ["python", "-m", "llmsec.plugins.garak_run"]
