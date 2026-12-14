use detectr::{Batch, Error, IocPackage, IocSnapshot, match_iocs};
use enrichr::{decode, encode};
use serde_json::{Value, json};

fn package(binding: Value) -> Value {
    json!({"format":"detectr.ioc-package/2","id":"cti","revision":"v2","mode":"streaming",
        "source":"feed","bindings":[binding]})
}
fn binding(kind: &str) -> Value {
    json!({"kind":kind,"field":"destination.ip","max_age":20})
}
fn feed(kind: &str, values: &[&str]) -> Value {
    let indicators: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(n, value)| {
            json!({
        "id":format!("ioc-{n}"),"kind":kind,"value":value,"observed_at":90,
        "applies_from":80,"applies_until":120,"expires_at":125})
        })
        .collect();
    json!({"format":"detectr.ioc-snapshot/2","tenant":"acme","source":"feed","revision":"r1",
        "coverage":"complete","retrieved_at":95,"expires_at":130,"indicators":indicators})
}
fn run(package: Value, snapshot: Value, fields: Value) -> Result<Value, Error> {
    let package = IocPackage::admit(&encode(&package)?)?;
    let snapshot: IocSnapshot = decode(&encode(&snapshot)?)?;
    let batch: Batch = decode(&encode(
        &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,
        "events":[{"id":"log-1","at":90,"logsource":{"product":"network","category":"connection"},
        "fields":fields}]}),
    )?)?;
    Ok(
        serde_json::to_value(match_iocs(&package, &snapshot, &batch)?)
            .map_err(enrichr::Error::from)?,
    )
}

#[test]
fn prefixes_match_address_boundaries_and_keep_all_contributors() -> Result<(), Error> {
    let f = feed(
        "ip_prefix",
        &["192.0.2.0/24", "192.0.2.255/32", "2001:db8::/32"],
    );
    for (ip, count) in [
        ("192.0.2.0", 1),
        ("192.0.2.255", 2),
        ("192.0.3.0", 0),
        ("2001:db8:ffff::1", 1),
        ("2001:db9::1", 0),
        ("::ffff:192.0.2.1", 0),
    ] {
        let result = run(
            package(binding("ip_prefix")),
            f.clone(),
            json!({"destination.ip":ip}),
        )?;
        let matches = result["alerts"][0]["matches"]
            .as_array()
            .map_or(0, Vec::len);
        assert_eq!(matches, count, "{ip}");
        if ip == "192.0.2.255" {
            assert_eq!(result["alerts"][0]["matches"][0]["value"], "192.0.2.0/24");
            assert_eq!(result["alerts"][0]["matches"][0]["observed_value"], ip);
        }
    }
    Ok(())
}

#[test]
fn prefix_extremes_and_malformed_networks_do_not_broaden_scope() -> Result<(), Error> {
    for (prefix, ip, want) in [
        ("0.0.0.0/0", "255.255.255.255", 1),
        ("::/0", "ffff::1", 1),
        ("2001:db8::1/128", "2001:db8::1", 1),
        ("2001:db8::1/128", "2001:db8::2", 0),
        ("0.0.0.0/0", "::1", 0),
        ("::/0", "192.0.2.1", 0),
    ] {
        let result = run(
            package(binding("ip_prefix")),
            feed("ip_prefix", &[prefix]),
            json!({"destination.ip":ip}),
        )?;
        assert_eq!(
            result["alerts"].as_array().map(Vec::len),
            Some(want),
            "{prefix} {ip}"
        );
    }
    for bad in [
        "192.0.2.5/24",
        "192.0.2.0/33",
        "::/129",
        "192.0.2.0/-1",
        "192.0.2.0/024",
        "192.0.2.0",
    ] {
        assert!(
            run(
                package(binding("ip_prefix")),
                feed("ip_prefix", &[bad]),
                json!({"destination.ip":"192.0.2.5"})
            )
            .is_err(),
            "{bad}"
        );
    }
    Ok(())
}

fn endpoint() -> Value {
    json!({"kind":"endpoint","field":"destination.ip","port_field":"destination.port",
        "protocol_field":"network.transport","max_age":20})
}

#[test]
fn endpoint_matching_requires_address_transport_and_port_together() -> Result<(), Error> {
    let f = feed(
        "endpoint",
        &["tcp://192.0.2.5:443", "udp://[2001:db8::1]:53"],
    );
    for (ip, port, protocol, want) in [
        ("192.0.2.5", 443, "TCP", 1),
        ("192.0.2.5", 80, "tcp", 0),
        ("192.0.2.5", 443, "udp", 0),
        ("192.0.2.6", 443, "tcp", 0),
        ("2001:0db8::1", 53, "UDP", 1),
    ] {
        let result = run(
            package(endpoint()),
            f.clone(),
            json!({"destination.ip":ip,"destination.port":port,"network.transport":protocol}),
        )?;
        assert_eq!(
            result["alerts"].as_array().map(Vec::len),
            Some(want),
            "{ip}:{port}/{protocol}"
        );
    }
    Ok(())
}

#[test]
fn missing_endpoint_parts_are_visible_and_malformed_parts_refuse() -> Result<(), Error> {
    let f = feed("endpoint", &["tcp://192.0.2.5:443"]);
    let result = run(
        package(endpoint()),
        f.clone(),
        json!({"destination.ip":"192.0.2.5"}),
    )?;
    assert_eq!(result["missing_field_values"], 1);
    assert_eq!(result["alerts"], json!([]));
    assert_eq!(result["coverage_complete"], false);
    for fields in [
        json!({"destination.ip":"192.0.2.5","destination.port":"443","network.transport":"tcp"}),
        json!({"destination.ip":"192.0.2.5","destination.port":65536,"network.transport":"tcp"}),
        json!({"destination.ip":"192.0.2.5","destination.port":443,"network.transport":"icmp"}),
    ] {
        assert!(run(package(endpoint()), f.clone(), fields).is_err());
    }
    for value in [
        "tcp://192.0.2.5:0",
        "https://192.0.2.5:443",
        "192.0.2.5:443",
        "tcp://evil.example:443",
    ] {
        assert!(run(package(endpoint()),feed("endpoint",&[value]),json!({"destination.ip":"192.0.2.5","destination.port":443,"network.transport":"tcp"})).is_err());
    }
    for mut b in [endpoint(), endpoint(), binding("ip")] {
        b["port_field"] = json!("destination.ip");
        assert!(IocPackage::admit(&encode(&package(b))?).is_err());
    }
    Ok(())
}

#[test]
fn a_missing_endpoint_field_does_not_hide_another_malformed_field() -> Result<(), Error> {
    let f = feed("endpoint", &["tcp://192.0.2.5:443"]);
    for fields in [
        json!({"destination.port":65536,"network.transport":"tcp"}),
        json!({"destination.ip":"broken","network.transport":"tcp"}),
        json!({"destination.ip":"192.0.2.5","destination.port":0}),
        json!({"network.transport":"icmp"}),
    ] {
        assert!(run(package(endpoint()), f.clone(), fields).is_err());
    }
    Ok(())
}

#[test]
fn zone_scoped_ipv6_endpoint_requires_a_scope_contract() {
    for endpoint_value in ["tcp://[fe80::1%7]:443", "tcp://[fe80::1%0]:443"] {
        assert!(
            run(
                package(endpoint()),
                feed("endpoint", &[endpoint_value]),
                json!({"destination.ip":"fe80::1","destination.port":443,"network.transport":"tcp"})
            )
            .is_err(),
            "{endpoint_value}"
        );
    }
}
