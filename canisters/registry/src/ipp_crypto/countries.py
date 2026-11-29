"""State codes: from the country of a CSCA certificate to the code its documents carry in the MRZ.

A trust-anchor leaf names its issuer by a three-letter code (csca.csca_leaf). The registration circuits compare
that code with the issuing state in the document's MRZ (DG1, characters 3 to 5 of the first line): `reg_dsc_*`
puts the leaf's code into comm_1, and `reg_sod_*` recomputes comm_1 from the MRZ's code. A leaf with another code
than its documents carry therefore accepts none of them.

MRZ codes are the ISO 3166-1 alpha-3 codes, with the exceptions of ICAO Doc 9303-3, section 5:

- Germany prints "D<<". The circuits turn that into "DEU" before they compare or disclose it, so leaves and
  disclosed nationalities say "DEU" (state_from_mrz does the same).
- Issuers that are not states have their own codes; _SPECIAL_ISSUERS lists those whose CSCA certificates are in
  the master lists we measured (docs/phase0/coverage.md), keyed by the country their certificates name.
- More codes exist that no certificate country maps to: GBD, GBN, GBO, GBP and GBS (kinds of British
  nationality), UNA and UNK (other United Nations documents), XXA, XXB, XXC and XXX (stateless persons,
  refugees, unspecified nationality) and further organisations (XPO, XCC, ...). Most of them appear as a
  nationality, not as an issuing state. If documents under a CSCA turn out to carry another issuing-state code
  than issuing_state() returns, the registry adds a second leaf for that code: csca_leaf takes any code.
"""

# ISO 3166-1: alpha-2 to alpha-3
_ISO_3166 = dict(
    pair.split(":")
    for pair in """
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
    """.split()
)

# Certificate countries outside ISO 3166-1, and the MRZ code of the issuer (ICAO Doc 9303-3, section 5)
_SPECIAL_ISSUERS = {
    "EU": "EUE",  # European Union (laissez-passer)
    "UN": "UNO",  # United Nations Organization
    "XO": "XOM",  # Sovereign Military Order of Malta
    "KS": "RKS",  # Kosovo, as its CSCA certificates name it
    "XK": "RKS",  # Kosovo, the user-assigned ISO code
}

_GERMANY_IN_MRZ = "D<<"


def issuing_state(certificate_country):
    """The issuing-state code for the leaf of a CSCA whose certificate subject has this country (C).

    Raises ValueError for a country it does not know, so that a new issuer is looked at, not guessed.
    """
    code = _SPECIAL_ISSUERS.get(certificate_country) or _ISO_3166.get(certificate_country)
    if code is None:
        raise ValueError("no MRZ code known for certificate country %r" % (certificate_country,))
    return code


def state_from_mrz(field):
    """A three-character state field of an MRZ as the circuits compare and disclose it: "D<<" becomes "DEU"."""
    if field == _GERMANY_IN_MRZ:
        return "DEU"
    check_state_code(field)
    return field


def check_state_code(code):
    """Raise ValueError unless `code` is three capital letters, the only form a leaf or a disclosure can have."""
    if not (isinstance(code, str) and len(code) == 3 and code.isascii() and code.isalpha() and code.isupper()):
        raise ValueError("not a three-letter state code: %r" % (code,))
