FROM python:3.13-alpine
RUN apk add --no-cache e2fsprogs e2fsprogs-extra sleuthkit file openssl git
RUN pip install --no-cache-dir PyYAML==6.0.3 evtx==0.19.0
COPY . /lab/
WORKDIR /work
ENTRYPOINT ["python", "/lab/main.py"]
