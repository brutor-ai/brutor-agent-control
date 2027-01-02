# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An AWS call for a tenant: with the tenant's keys, and to the address that was judged."""

from __future__ import annotations

import socket

import pytest

from app.services.outbound_aws import AwsDestinationRefused, tenant_aws_client

KEYS = {"aws_access_key_id": "AKIAEXAMPLE", "aws_secret_access_key": "secret"}


def _client(monkeypatch, *addresses):
    """An S3 client of a tenant's endpoint; each lookup of its name gives the next address."""
    answers = list(addresses)

    def look_up(host, port, *args, **kwargs):
        address = answers.pop(0) if len(answers) > 1 else answers[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]

    asked = []

    def connect(address, *args, **kwargs):
        asked.append(address[0])
        raise ConnectionRefusedError("nobody is called in a test")

    from botocore.config import Config

    client = tenant_aws_client("s3", region_name="eu-north-1", endpoint_url="http://store.customer.example",
                               config=Config(retries={"max_attempts": 0}), **KEYS)
    monkeypatch.setattr(socket, "getaddrinfo", look_up)
    monkeypatch.setattr("urllib3.util.connection.create_connection", connect)
    return client, asked


def test_the_connection_goes_to_the_judged_address(monkeypatch):
    client, asked = _client(monkeypatch, "93.184.216.34")
    with pytest.raises(Exception):
        client.list_buckets()
    assert asked and set(asked) == {"93.184.216.34"}


def test_a_name_that_moves_between_the_check_and_the_connection_is_refused(monkeypatch):
    client, asked = _client(monkeypatch, "93.184.216.34", "169.254.169.254")
    with pytest.raises(Exception) as refused:
        client.list_buckets()
    assert asked == [] and "metadata" in str(refused.value)


def _of_two_addresses(monkeypatch, first, second, failure=ConnectionRefusedError("nobody listens here")):
    """A client whose endpoint's name has two addresses; no connection is ever made."""
    client, _ = _client(monkeypatch, "93.184.216.34")
    asked = []

    def look_up(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))
                for address in (first, second)]

    def connect(address, *args, **kwargs):
        asked.append(address[0])
        raise failure

    monkeypatch.setattr(socket, "getaddrinfo", look_up)
    monkeypatch.setattr("urllib3.util.connection.create_connection", connect)
    return client, asked


@pytest.mark.parametrize("failure", [ConnectionRefusedError("nobody listens here"), socket.timeout("no answer")])
def test_when_the_first_address_does_not_answer_the_next_is_tried(monkeypatch, failure):
    """A host with an IPv6 address first, called from where only IPv4 leads out."""
    client, asked = _of_two_addresses(monkeypatch, "2606:2800:220:1::1", "93.184.216.34", failure)
    with pytest.raises(Exception) as failed:
        client.list_buckets()
    assert asked == ["2606:2800:220:1::1", "93.184.216.34"]
    assert "store.customer.example" in str(failed.value), "the error names the host that was asked for"


@pytest.mark.parametrize("keys", [{}, {"aws_access_key_id": "AKIAEXAMPLE"}, {"aws_secret_access_key": " "}])
def test_without_the_tenants_keys_nothing_is_called_as_us(keys):
    with pytest.raises(AwsDestinationRefused):
        tenant_aws_client("s3", **{"aws_access_key_id": None, "aws_secret_access_key": None, **keys})
