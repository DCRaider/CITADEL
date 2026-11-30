# An approved Python 3.12 base image must already be present in the airgap.
# Pass a digest-pinned BASE_IMAGE through build_offline.sh.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app
WORKDIR /app

# Only first-party runtime modules and the offline pod entrypoint enter the
# image. The ARTEX research tars, legacy prototype, release archives, and
# workstation data are never copied into this runtime image.
COPY counterchain/ /app/counterchain/
COPY boundarywatch/ /app/boundarywatch/
COPY deploy/entrypoint.py /app/deploy/entrypoint.py

# Source files may arrive mode 0600 in an offline package. Permit OpenShift's
# namespace-assigned arbitrary non-root UID to read code, without allowing it
# to modify the read-only image at runtime.
RUN chmod -R a+rX /app
USER 10001:0

ENTRYPOINT ["python", "/app/deploy/entrypoint.py"]
CMD ["serve"]
