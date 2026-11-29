//! State codes (crypto-py/ipp_crypto/countries.py): from the country of a CSCA certificate to the code its documents
//! carry in the MRZ.
//!
//! A trust-anchor leaf names its issuer by a three-letter code. The registration circuits compare that code with the
//! issuing state in the document's MRZ, so a leaf with another code than its documents carry accepts none of them.
//! MRZ codes are the ISO 3166-1 alpha-3 codes with the exceptions of ICAO Doc 9303-3, section 5: Germany prints
//! "D<<", which the circuits turn into "DEU"; issuers that are not states have their own codes.

/// Three capital letters: the only form a leaf or a disclosure can have.
pub type StateCode = [u8; 3];

/// ISO 3166-1: alpha-2 to alpha-3.
const ISO_3166: &str = "
    AD:AND AE:ARE AF:AFG AG:ATG AI:AIA AL:ALB AM:ARM AO:AGO AQ:ATA AR:ARG AS:ASM AT:AUT AU:AUS AW:ABW AX:ALA AZ:AZE
    BA:BIH BB:BRB BD:BGD BE:BEL BF:BFA BG:BGR BH:BHR BI:BDI BJ:BEN BL:BLM BM:BMU BN:BRN BO:BOL BQ:BES BR:BRA BS:BHS
    BT:BTN BV:BVT BW:BWA BY:BLR BZ:BLZ
    CA:CAN CC:CCK CD:COD CF:CAF CG:COG CH:CHE CI:CIV CK:COK CL:CHL CM:CMR CN:CHN CO:COL CR:CRI CU:CUB CV:CPV CW:CUW
    CX:CXR CY:CYP CZ:CZE
    DE:DEU DJ:DJI DK:DNK DM:DMA DO:DOM DZ:DZA
    EC:ECU EE:EST EG:EGY EH:ESH ER:ERI ES:ESP ET:ETH
    FI:FIN FJ:FJI FK:FLK FM:FSM FO:FRO FR:FRA
    GA:GAB GB:GBR GD:GRD GE:GEO GF:GUF GG:GGY GH:GHA GI:GIB GL:GRL GM:GMB GN:GIN GP:GLP GQ:GNQ GR:GRC GS:SGS GT:GTM
    GU:GUM GW:GNB GY:GUY
    HK:HKG HM:HMD HN:HND HR:HRV HT:HTI HU:HUN
    ID:IDN IE:IRL IL:ISR IM:IMN IN:IND IO:IOT IQ:IRQ IR:IRN IS:ISL IT:ITA
    JE:JEY JM:JAM JO:JOR JP:JPN
    KE:KEN KG:KGZ KH:KHM KI:KIR KM:COM KN:KNA KP:PRK KR:KOR KW:KWT KY:CYM KZ:KAZ
    LA:LAO LB:LBN LC:LCA LI:LIE LK:LKA LR:LBR LS:LSO LT:LTU LU:LUX LV:LVA LY:LBY
    MA:MAR MC:MCO MD:MDA ME:MNE MF:MAF MG:MDG MH:MHL MK:MKD ML:MLI MM:MMR MN:MNG MO:MAC MP:MNP MQ:MTQ MR:MRT MS:MSR
    MT:MLT MU:MUS MV:MDV MW:MWI MX:MEX MY:MYS MZ:MOZ
    NA:NAM NC:NCL NE:NER NF:NFK NG:NGA NI:NIC NL:NLD NO:NOR NP:NPL NR:NRU NU:NIU NZ:NZL
    OM:OMN
    PA:PAN PE:PER PF:PYF PG:PNG PH:PHL PK:PAK PL:POL PM:SPM PN:PCN PR:PRI PS:PSE PT:PRT PW:PLW PY:PRY
    QA:QAT
    RE:REU RO:ROU RS:SRB RU:RUS RW:RWA
    SA:SAU SB:SLB SC:SYC SD:SDN SE:SWE SG:SGP SH:SHN SI:SVN SJ:SJM SK:SVK SL:SLE SM:SMR SN:SEN SO:SOM SR:SUR SS:SSD
    ST:STP SV:SLV SX:SXM SY:SYR SZ:SWZ
    TC:TCA TD:TCD TF:ATF TG:TGO TH:THA TJ:TJK TK:TKL TL:TLS TM:TKM TN:TUN TO:TON TR:TUR TT:TTO TV:TUV TW:TWN TZ:TZA
    UA:UKR UG:UGA UM:UMI US:USA UY:URY UZ:UZB
    VA:VAT VC:VCT VE:VEN VG:VGB VI:VIR VN:VNM VU:VUT
    WF:WLF WS:WSM
    YE:YEM YT:MYT
    ZA:ZAF ZM:ZMB ZW:ZWE
";

/// Certificate countries outside ISO 3166-1 and the MRZ code of the issuer (ICAO Doc 9303-3, section 5): the
/// European Union, the United Nations, the Order of Malta, and Kosovo under both names its certificates use.
const SPECIAL_ISSUERS: &str = "EU:EUE UN:UNO XO:XOM KS:RKS XK:RKS";

/// Utopia, the specimen state of ICAO Doc 9303, for synthetic test passports. Accepted in test mode only.
const TEST_ONLY: &str = "UT:UTO";

fn lookup(table: &str, certificate_country: &str) -> Option<StateCode> {
    table
        .split_whitespace()
        .filter_map(|pair| pair.split_once(':'))
        .find(|(country, _)| *country == certificate_country)
        .map(|(_, code)| code.as_bytes().try_into().expect("a table code is three letters"))
}

/// The issuing-state code for the leaf of a CSCA whose certificate subject has this country (C), or None for a
/// country it does not know, so that a new issuer is looked at, not guessed.
pub fn issuing_state(certificate_country: &str, test_mode: bool) -> Option<StateCode> {
    lookup(SPECIAL_ISSUERS, certificate_country)
        .or_else(|| lookup(ISO_3166, certificate_country))
        .or_else(|| test_mode.then(|| lookup(TEST_ONLY, certificate_country)).flatten())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::crypto_py;

    #[test]
    fn every_code_matches_crypto_py() {
        let v = &crypto_py()["issuing_state"];
        let known = v["known"].as_object().unwrap();
        assert!(known.len() > 250);
        for a in b'A'..=b'Z' {
            for b in b'A'..=b'Z' {
                let country = String::from_utf8(vec![a, b]).unwrap();
                let want = known.get(&country).map(|c| c.as_str().unwrap().as_bytes().to_vec());
                assert_eq!(issuing_state(&country, false).map(|c| c.to_vec()), want, "{country}");
            }
        }
        for country in v["unknown"].as_array().unwrap() {
            assert_eq!(issuing_state(country.as_str().unwrap(), false), None, "{country}");
        }
    }

    #[test]
    fn utopia_exists_in_test_mode_only() {
        assert_eq!(issuing_state("UT", true), Some(*b"UTO"));
        assert_eq!(issuing_state("UT", false), None);
        assert_eq!(issuing_state("DE", true), Some(*b"DEU"));
        assert_eq!(issuing_state("ZZ", true), None);
    }
}
