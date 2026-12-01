use dhcproto::Name;
use log::warn;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::{CFType, TCFType};
use system_configuration::core_foundation::dictionary::CFDictionary;
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::SCDynamicStoreBuilder;

pub(crate) fn host_search_domains() -> Vec<Name> {
    let Some(store) = SCDynamicStoreBuilder::new("Softnet").build() else {
        warn!("Could not open the system configuration store for DNS search domains");
        return Vec::new();
    };
    let Some(dns) = store.get("State:/Network/Global/DNS") else {
        return Vec::new();
    };
    let Some(dns) = dns.into_CFType().downcast_into::<CFDictionary>() else {
        warn!("Expected a dictionary for the host DNS configuration");
        return Vec::new();
    };

    search_domains(&dns)
}

fn search_domains(dns: &CFDictionary) -> Vec<Name> {
    // The configuration store returns a dictionary of property list values keyed by CFStrings.
    let dns =
        unsafe { CFDictionary::<CFString, CFType>::wrap_under_get_rule(dns.as_concrete_TypeRef()) };
    let mut domains = Vec::new();
    if let Some(search) = dns.find(CFString::new("SearchDomains")) {
        if let Some(search) = search.downcast::<CFArray>() {
            // The property list array may contain Core Foundation types other than strings.
            let search =
                unsafe { CFArray::<CFType>::wrap_under_get_rule(search.as_concrete_TypeRef()) };
            for entry in &search {
                if let Some(name) = parse_domain(&entry)
                    && !domains.contains(&name)
                {
                    domains.push(name);
                }
            }
        } else {
            warn!("Expected an array for the host DNS search domains");
        }
    }

    if domains.is_empty()
        && let Some(domain) = dns.find(CFString::new("DomainName"))
        && let Some(name) = parse_domain(&domain)
    {
        domains.push(name);
    }
    domains
}

fn parse_domain(value: &CFType) -> Option<Name> {
    if let Some(value) = value.downcast::<CFString>()
        && let Ok(mut name) = Name::from_utf8(value.to_string())
        && !name.is_root()
    {
        name.set_fqdn(true);
        return Some(name);
    }
    warn!("Ignoring an invalid host DNS search domain");
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use system_configuration::core_foundation::number::CFNumber;

    #[test]
    fn preserves_search_order_and_skips_duplicate_or_invalid_entries() {
        let domains = CFArray::from_CFTypes(&[
            CFString::new("lab.example").as_CFType(),
            CFNumber::from(42).as_CFType(),
            CFString::new("LAB.EXAMPLE.").as_CFType(),
            CFString::new(".").as_CFType(),
            CFString::new("example.net").as_CFType(),
        ]);
        let dns = CFDictionary::from_CFType_pairs(&[
            (CFString::new("SearchDomains"), domains.as_CFType()),
            (
                CFString::new("DomainName"),
                CFString::new("ignored.example").as_CFType(),
            ),
        ])
        .into_untyped();

        assert_eq!(
            search_domains(&dns),
            [
                Name::from_ascii("lab.example.").unwrap(),
                Name::from_ascii("example.net.").unwrap(),
            ]
        );
    }

    #[test]
    fn falls_back_to_default_domain_when_no_search_list_is_configured() {
        let dns = CFDictionary::from_CFType_pairs(&[(
            CFString::new("DomainName"),
            CFString::new("lab.example").as_CFType(),
        )])
        .into_untyped();

        assert_eq!(
            search_domains(&dns),
            [Name::from_ascii("lab.example.").unwrap()]
        );
    }
}
