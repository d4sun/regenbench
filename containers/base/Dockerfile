# ReGenBench shared base image.
#
# Ubuntu 24.04 (noble) + Python 3.13 + common dependencies
# (CPU-only PyTorch, pickletools, strace).
#
# Reproducibility: apt packages and pip packages are version-pinned.
# Note: Python 3.13 is not in Ubuntu 24.04's default repos; it comes from
# the deadsnakes PPA (https://launchpad.net/~deadsnakes/+archive/ubuntu/ppa).

FROM docker.io/library/ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Etc/UTC \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Base tooling needed to bootstrap the PPA and Python installation.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        apt-transport-https \
        ca-certificates \
        curl \
        gnupg \
        software-properties-common \
    && apt-key adv --keyserver keyserver.ubuntu.com --recv-keys F23C5A6CF475977595C89F51BA6932366A755776 \
    && add-apt-repository -y "deb https://ppa.launchpadcontent.net/deadsnakes/ppa/ubuntu noble main" \
    && apt-get update

# Python 3.13 (deadsnakes) + common dependencies.
RUN apt-get install -y --no-install-recommends \
        python3.13 \
        python3.13-venv \
        python3.13-dev \
        git \
        strace \
    && python3.13 -m ensurepip \
    && update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.13 1 \
    && rm -rf /var/lib/apt/lists/*

# CPU-only PyTorch (scanner inference does not require a GPU).
RUN python3.13 -m pip install --no-cache-dir \
        --index-url https://download.pytorch.org/whl/cpu \
        torch==2.13.0+cpu \
        numpy==2.3.5

# PyYAML: required at import time by pipeline/registry.py (dangerous-callable
# registry) and scripts/run_pilot_campaign.py, which run in this base image.
# Installed from PyPI (the torch CPU index above does not host it).
RUN python3.13 -m pip install --no-cache-dir pyyaml==6.0.3

# pandas, sympy, IPython: modules referenced by registry callables
# (pandas.eval, sympy.sympify, IPython.utils.process.system). The base image
# is the validity-load sandbox, so torch.load of candidates that GLOBAL these
# must not fail with ModuleNotFoundError. From PyPI, pinned for reproducibility.
RUN python3.13 -m pip install --no-cache-dir \
        pandas==2.2.3 \
        sympy==1.13.3 \
        ipython==8.30.0

# transformers: the HF training metadata in seed and candidate pickles names
# transformers.training_args and transformers.trainer_utils (see
# pipeline/sanitizer.py). Without it, validity torch.load fails with
# ModuleNotFoundError on every candidate and the campaign confirms nothing.
# Pinned to 4.x: transformers 5.x dropped TrainingArguments.include_for_metrics,
# so 4.x is the release that unpickles the HF training metadata in our seeds.
RUN python3.13 -m pip install --no-cache-dir transformers==4.57.6 accelerate==1.16.0

# Verify the base surface: torch + pickletools import, strace present.
RUN python3.13 -c "import torch, pickletools; print('torch', torch.__version__)" \
    && strace --version | head -n1