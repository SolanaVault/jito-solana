//! Compile Arber's supported queries once, while parsing the service config.
//! AccountsDb receives only the enabled rules. No feature checks on account writes.
use {
    crate::ProgramAccountsRule as Rule,
    serde::{Deserialize, Deserializer, de::Error},
    solana_pubkey::{Pubkey, pubkey},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    enabled: bool,
    payer: Option<String>,
    #[serde(default = "on")]
    global_alts: bool,
    #[serde(default = "on")]
    pumpswap_detours: bool,
    #[serde(default = "on")]
    dormant_siblings: bool,
    #[serde(default = "on")]
    jupiter_venues: bool,
    #[serde(default)]
    liquidation: Liquidation,
}

fn on() -> bool {
    true
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Liquidation {
    kamino: bool,
    marginfi: bool,
    save: bool,
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Rule>, D::Error> {
    let index = Index::deserialize(d)?;
    if !index.enabled {
        return Ok(Vec::new());
    }
    let payer = index
        .payer
        .as_deref()
        .ok_or_else(|| D::Error::missing_field("arber_program_index.payer"))?
        .parse::<Pubkey>()
        .map_err(|e| D::Error::custom(format!("invalid arber_program_index.payer: {e}")))?;
    if payer == Pubkey::default() {
        return Err(D::Error::custom(
            "arber_program_index.payer cannot be the system program",
        ));
    }
    Ok(index.rules(payer))
}

impl Rule {
    fn new(program: Pubkey) -> Self {
        Self {
            program,
            protected: true,
            data_size: None,
            memcmp: Vec::new(),
            data_slice: None,
            partition_pubkey_offset: None,
        }
    }

    fn bulk(mut self) -> Self {
        self.protected = false;
        self
    }

    fn size(mut self, bytes: u64) -> Self {
        self.data_size = Some(bytes);
        self
    }

    fn matches(mut self, offset: usize, bytes: &[u8]) -> Self {
        self.memcmp.push((offset, bytes.to_vec()));
        self
    }

    fn slice(mut self, offset: usize, length: usize) -> Self {
        self.data_slice = Some((offset, length));
        self
    }
}

const ALT: Pubkey = pubkey!("AddressLookupTab1e1111111111111111111111111");
const KLEND: Pubkey = pubkey!("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD");
const UNSTAKER_V3: Pubkey = pubkey!("2rU1oCHtQ7WJUvy15tKtFvxdYNNSc3id7AzUcjeFSddo");
const MARGINFI: Pubkey = pubkey!("MFv2hWf31Z9kbCa1snEPYctwafyhdvnV7FZnsebVacA");
const SAVE: Pubkey = pubkey!("So1endDq2YkqhipRh3WViPa8hdiSpxWy6z3Z6tMCpAo");
const PUMPSWAP: Pubkey = pubkey!("pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA");
const WSOL: Pubkey = pubkey!("So11111111111111111111111111111111111111112");

const STAKE_POOLS: [Pubkey; 3] = [
    pubkey!("SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy"),
    pubkey!("SP12tWFxD9oJsVWNavTTBZvMbA6gkAmxtVgxdqvyvhY"),
    pubkey!("SPMBzsVUuoHA4Jm6KunbsotaahvVikZs1JyTW6iJvbn"),
];

// Anchor LstInfo discriminator, including older layouts.
const LST_INFO: [u8; 8] = [79, 113, 226, 60, 171, 8, 142, 33];

const JUPITER_MARKETS: [(Pubkey, u64); 10] = [
    (pubkey!("QuaNtZsgYRe5Z9Bk4LZ4cTD9tbkVoyCNf1R2BN9bBDv"), 2280), // Quantum
    (pubkey!("goonuddtQRrWqqn5nFyczVKaie28f3kDkHWkHtURSLE"), 2048), // GoonFi
    (pubkey!("TessVdML9pBGgG9yGks7o4HewRaXVAMuoVj4x83GLQH"), 1264), // TesseraV
    (
        pubkey!("BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi"),
        2048,
    ), // BisonFi
    (
        pubkey!("9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp"),
        1728,
    ), // HumidiFi
    (
        pubkey!("HBVw6bZtcCaezhcBrmfyXBSBRWCdv72271xQ4GPvms2z"),
        2216,
    ), // Obsidian V2
    (
        pubkey!("HBVw6bZtcCaezhcBrmfyXBSBRWCdv72271xQ4GPvms2z"),
        1320,
    ), // Obsidian V3
    (pubkey!("Archer8kgiavM61GyusMzaaS2ft5sALtNsD1HxkUPMhy"), 272), // Archer
    (pubkey!("ojh19ojaKduoJZuaJADhcVGp4xt1TcdAvZmpVsCorch"), 658),  // Scorch backend
    (
        pubkey!("ZERor4xhbUycZ6gb9ntrhqscUcZmAbQDjEAtCf4hbZY"),
        38176,
    ), // ZeroFi
];

// Match the market header only. Deriverse accounts have variable-length tails.
const NATIVE_MARKETS: [(Pubkey, [u8; 8]); 2] = [
    (
        pubkey!("DRVSpZ2YUYYKgZP8XtLhAGtT1zYSCKzeHfb4DgRnrgqD"),
        [7, 0, 0, 0, 1, 0, 0, 0],
    ), // Deriverse spot
    (
        pubkey!("REALQqNEomY6cQGZJUGwywTBD2UmDT32rZcNnfxQ5N2"),
        [247, 237, 227, 245, 215, 195, 222, 70],
    ), // Byreal CLMM
];

struct Sibling {
    program: Pubkey,
    size: u64,
    discriminator: [u8; 8],
    mints: [usize; 2],
    slice: (usize, usize),
}

const SIBLINGS: [Sibling; 3] = [
    Sibling {
        program: pubkey!("LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo"),
        size: 904,
        discriminator: [33, 11, 49, 98, 181, 101, 177, 13],
        mints: [88, 120],
        slice: (56, 160),
    },
    Sibling {
        program: pubkey!("CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK"),
        size: 1544,
        discriminator: [247, 237, 227, 245, 215, 195, 222, 70],
        mints: [73, 105],
        slice: (73, 160),
    },
    Sibling {
        program: pubkey!("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc"),
        size: 653,
        discriminator: [63, 149, 209, 12, 225, 128, 99, 9],
        mints: [101, 181],
        slice: (101, 168),
    },
];

impl Index {
    fn rules(&self, payer: Pubkey) -> Vec<Rule> {
        let mut rules = vec![Rule::new(ALT).matches(22, payer.as_ref())];
        if self.global_alts {
            rules.push(Rule::new(ALT).bulk().slice(4, 8));
        }
        if self.liquidation.kamino {
            rules.push(Rule::new(KLEND).size(8624));
            rules.push(
                Rule::new(KLEND)
                    .bulk()
                    .size(3344)
                    .matches(2287, &[1])
                    .slice(32, 32),
            );
        }
        for program in STAKE_POOLS {
            rules.push(Rule::new(program).size(611));
        }
        rules.push(Rule::new(UNSTAKER_V3).matches(0, &LST_INFO));
        if self.liquidation.marginfi {
            // Banks can grow in place. Only match the discriminator.
            rules.push(Rule::new(MARGINFI).matches(0, &[142, 49, 166, 242, 50, 66, 97, 188]));
            rules.push(Rule::new(MARGINFI).bulk().size(2312).slice(0, 0));
        }
        if self.liquidation.save {
            rules.push(Rule::new(SAVE).bulk().size(1300).slice(202, 2));
        }
        if self.jupiter_venues {
            for (program, size) in JUPITER_MARKETS {
                rules.push(Rule::new(program).size(size));
            }
            for (program, discriminator) in NATIVE_MARKETS {
                rules.push(Rule::new(program).matches(0, &discriminator));
            }
        }
        if self.dormant_siblings {
            for venue in SIBLINGS {
                for mint in venue.mints {
                    rules.push(
                        Rule::new(venue.program)
                            .bulk()
                            .size(venue.size)
                            .matches(0, &venue.discriminator)
                            .matches(mint, WSOL.as_ref())
                            .slice(venue.slice.0, venue.slice.1),
                    );
                }
            }
        }
        if self.pumpswap_detours {
            let mut rule = Rule::new(PUMPSWAP)
                .bulk()
                .matches(0, &[241, 154, 109, 4, 17, 177, 109, 188]);
            rule.partition_pubkey_offset = Some(75);
            rules.push(rule);
        }
        // No length filter, including for accounts with Token-2022 extensions.
        for program in [spl_token_interface::ID, spl_token_2022_interface::ID] {
            rules.push(Rule::new(program).matches(32, payer.as_ref()).slice(0, 0));
        }
        rules
    }
}

/// Preserve explicit filters and any extra reserve protection. Do not
/// allocate an additional AccountsDb index for a matching built-in rule.
pub(super) fn extend(explicit: &mut Vec<Rule>, builtins: Vec<Rule>) {
    for rule in builtins {
        if let Some(existing) = explicit.iter_mut().find(|other| {
            other.program == rule.program
                && other.data_size == rule.data_size
                && other.memcmp == rule.memcmp
                && other.data_slice == rule.data_slice
                && other.partition_pubkey_offset == rule.partition_pubkey_offset
        }) {
            existing.protected |= rule.protected;
        } else {
            explicit.push(rule);
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Config, validate_program_accounts},
        std::path::Path,
    };

    fn configured(options: &str) -> Vec<Rule> {
        let payer = Pubkey::new_from_array([42; 32]);
        let config: Config = json5::from_str(&format!(
            "{{ipc_control_path:'test', arber_program_index:{{enabled:true, payer:'{payer}', \
             {options}}}}}"
        ))
        .unwrap();
        config.arber_program_index
    }

    #[test]
    fn vault_program_index_defaults_and_switches() {
        let base = configured("");
        validate_program_accounts(&base).unwrap();
        assert_eq!(base.len(), 27);
        assert!(
            base.iter()
                .all(|r| ![KLEND, MARGINFI, SAVE].contains(&r.program))
        );
        for (setting, range) in [
            ("global_alts: false", 1..2),
            ("jupiter_venues: false", 6..18),
            ("dormant_siblings: false", 18..24),
            ("pumpswap_detours: false", 24..25),
        ] {
            let mut expected = base.clone();
            expected.drain(range);
            assert_eq!(configured(setting), expected, "{setting}");
        }
        let docker = configured("liquidation: {kamino:true, marginfi:true}");
        assert_eq!(docker.len(), 31);
        assert!(docker.iter().all(|r| r.program != SAVE));
        let all = configured("liquidation: {kamino:true, marginfi:true, save:true}");
        assert_eq!(all.len(), 32);
        validate_program_accounts(&all).unwrap();
        let bulk: Vec<_> = all
            .iter()
            .enumerate()
            .filter_map(|(i, r)| (!r.protected).then_some(i))
            .collect();
        assert_eq!(bulk, [1, 3, 9, 10, 23, 24, 25, 26, 27, 28, 29]);
        for (program, header) in NATIVE_MARKETS {
            let rule = Rule::new(program).matches(0, &header);
            assert!(base.contains(&rule));
            assert!(docker.contains(&rule));
            assert!(all.contains(&rule));
        }
        for (i, offset) in [(0, 22), (30, 32), (31, 32)] {
            assert_eq!(all[i].memcmp, [(offset, vec![42; 32])]);
        }
    }

    #[test]
    fn vault_program_index_validates_settings() {
        for option in [
            "enabled:true",
            "enabled:true,payer:'invalid'",
            "enabled:true,payer:'11111111111111111111111111111111'",
            "enabled:false,global_alt:true",
            "enabled:false,liquidation:{kamion:true}",
            "enabled:false,max_keys:{}",
        ] {
            let text = format!("{{ipc_control_path:'test', arber_program_index:{{{option}}}}}");
            assert!(json5::from_str::<Config>(&text).is_err(), "{option}");
        }
        let disabled: Config =
            json5::from_str("{ipc_control_path:'test', arber_program_index:{enabled:false}}")
                .unwrap();
        assert!(disabled.arber_program_index.is_empty());
    }

    #[test]
    fn vault_program_index_keeps_custom_rules_and_detects_partition_conflicts() {
        let mut rules = configured("");
        rules[0].protected = false;
        rules[1].protected = true;
        let custom = Rule::new(ALT).size(192);
        rules.push(custom.clone());
        extend(&mut rules, configured(""));
        assert_eq!(rules.len(), 28);
        assert!(rules[0].protected && rules[1].protected);
        assert!(rules.contains(&custom));
        validate_program_accounts(&rules).unwrap();
        rules.push(Rule::new(PUMPSWAP));
        assert!(validate_program_accounts(&rules).is_err());
    }

    #[test]
    #[ignore = "requires an exported image profile config and the matching compact CLI config"]
    fn vault_program_index_matches_image() {
        let load = |name| {
            crate::load_config(Path::new(&std::env::var(name).unwrap()))
                .unwrap()
                .program_accounts
        };
        let expected = load("VAULT_TEST_CONFIG");
        let mut actual = load("VAULT_TEST_COMPACT_CONFIG");
        assert!(!expected.is_empty());
        assert_eq!(actual.len(), expected.len());
        for rule in expected {
            let position = actual
                .iter()
                .position(|other| *other == rule)
                .unwrap_or_else(|| panic!("missing image query {rule:?}"));
            actual.swap_remove(position);
        }
    }
}
