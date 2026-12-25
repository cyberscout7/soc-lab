FROM python:3.13-alpine
RUN apk add --no-cache e2fsprogs e2fsprogs-extra sleuthkit file openssl
COPY *.py /lab/
WORKDIR /work
ENTRYPOINT ["python", "/lab/main.py"]
