FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Pinned so a rule tested here converts and evaluates the same way on every run.
# pySigma stays on 1.x until the Elastic and Kusto backends support pySigma 2
# (pysigma-backend-elasticsearch 2.1.1 and pysigma-backend-kusto 1.0.1 require pysigma<2).
RUN pip install --no-cache-dir \
        pysigma==1.5.1 \
        sigma-cli==3.1.0 \
        pysigma-backend-sqlite==2.0.0 \
        pysigma-backend-splunk==2.1.0 \
        pysigma-backend-elasticsearch==2.1.1 \
        pysigma-backend-kusto==1.0.1

WORKDIR /sigma

COPY sigma_validate.py ./

ENTRYPOINT ["python3", "sigma_validate.py"]
