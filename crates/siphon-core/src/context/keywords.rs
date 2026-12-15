//! Context keyword definitions for all pattern categories.
//!
//! Each entry maps (category, sub_category) to a set of keywords and
//! a context distance value.

use super::ContextEntry;

/// All context keywords indexed by (category, sub_category).
pub static CONTEXT_KEYWORDS: &[(&str, &str, ContextEntry)] = &[
    // Credit Card Numbers
    (
        "Credit Card Numbers",
        "Visa",
        ContextEntry {
            keywords: &[
                "visa",
                "credit card",
                "card number",
                "card no",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "karten-nr",
                "kartennummer",
                "kreditkarte",
                "n. carta",
                "no de tarjeta",
                "no do cartão",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "MasterCard",
        ContextEntry {
            keywords: &[
                "mastercard",
                "master card",
                // Short "mc" abbreviation. Keywords this short must be
                // whole words (see `is_word_bounded`), so "mc" matches
                // "MC: 4929-..." at the start of a line but not McMahon,
                // PMC or DMC.
                "mc",
                "/mc",
                "credit card",
                "card number",
                "card no",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "karten-nr",
                "kartennummer",
                "kreditkarte",
                "n. carta",
                "no de tarjeta",
                "no do cartão",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "Amex",
        ContextEntry {
            keywords: &[
                "amex",
                "american express",
                "credit card",
                "card number",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "kartennummer",
                "kreditkarte",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "Discover",
        ContextEntry {
            keywords: &[
                "discover",
                "credit card",
                "card number",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "kartennummer",
                "kreditkarte",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "JCB",
        ContextEntry {
            keywords: &[
                "jcb",
                "credit card",
                "card number",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "kartennummer",
                "kreditkarte",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "Diners Club",
        ContextEntry {
            keywords: &[
                "diners club",
                "diners",
                "credit card",
                "card number",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "kartennummer",
                "kreditkarte",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    (
        "Credit Card Numbers",
        "UnionPay",
        ContextEntry {
            keywords: &[
                "unionpay",
                "union pay",
                "credit card",
                "card number",
                "pan",
                "primary account",
                // French / Français
                "carte de credit",
                "carte de crédit",
                "compte principal",
                "no de carte",
                "numero de carte",
                "numéro de carte",
                // ES/DE/IT/PT
                "carta di credito",
                "cartao de credito",
                "cartão de crédito",
                "conta principal",
                "conto principale",
                "cuenta principal",
                "hauptkonto",
                "kartennummer",
                "kreditkarte",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero do cartao",
                "número de tarjeta",
                "número do cartão",
                "tarjeta de credito",
                "tarjeta de crédito",
            ],
            distance: 50,
        },
    ),
    // Primary Account Numbers
    (
        "Primary Account Numbers",
        "PAN",
        ContextEntry {
            keywords: &[
                "pan",
                "primary account number",
                "account number",
                "card number",
                "cardholder number",
                "full card",
                // French / Français
                "no de carte",
                "no de compte",
                "numero de carte",
                "numero de compte",
                "numéro de carte",
                "numéro de compte",
                // ES/DE/IT/PT
                "kartennummer",
                "kontonummer",
                "numero da conta",
                "numero de cuenta",
                "numero de tarjeta",
                "numero della carta",
                "numero di carta",
                "numero di conto",
                "numero do cartao",
                "número da conta",
                "número de cuenta",
                "número de tarjeta",
                "número do cartão",
            ],
            distance: 50,
        },
    ),
    (
        "Primary Account Numbers",
        "Masked PAN",
        ContextEntry {
            keywords: &[
                "masked pan",
                "truncated pan",
                "masked card",
                "truncated card",
                "last four",
                "first six",
            ],
            distance: 50,
        },
    ),
    // Card Track Data
    (
        "Card Track Data",
        "Track 1 Data",
        ContextEntry {
            keywords: &[
                "track 1",
                "track1",
                "magnetic stripe",
                "magstripe",
                "swipe data",
                "card track",
            ],
            distance: 50,
        },
    ),
    (
        "Card Track Data",
        "Track 2 Data",
        ContextEntry {
            keywords: &[
                "track 2",
                "track2",
                "magnetic stripe",
                "magstripe",
                "swipe data",
                "card track",
            ],
            distance: 50,
        },
    ),
    // Card Expiration Dates
    (
        "Card Expiration Dates",
        "Card Expiry",
        ContextEntry {
            keywords: &[
                "expiry",
                "expiration",
                "exp date",
                "exp",
                "valid thru",
                "valid through",
                "good thru",
                "card expires",
                "mm/yy",
                // French / Français
                "carte expire",
                "date d'exp",
                "date d'expiration",
                "valide jusqu'au",
                "échéance",
                // ES/DE/IT/PT
                "ablaufdatum",
                "caducidad",
                "data de validade",
                "data di scadenza",
                "fecha de caducidad",
                "gültig bis",
                "scadenza",
                "validade",
                "vencimento",
                "vencimiento",
            ],
            distance: 30,
        },
    ),
    // Contact Information
    (
        "Contact Information",
        "Email Address",
        ContextEntry {
            keywords: &[
                "email",
                "e-mail",
                "email address",
                "mail to",
                "contact",
                // French / Français
                "adresse courriel",
                "adresse électronique",
                "coordonnées",
                "courriel",
                "courrier électronique",
                "destinataire",
                "envoyer à",
                // ES/DE/IT/PT
                "correio eletronico",
                "correio eletrônico",
                "correo",
                "correo electrónico",
                "direccion de correo",
                "dirección de correo",
                "e-mail-adresse",
                "endereco de email",
                "endereço de email",
                "indirizzo di posta",
                "indirizzo email",
                "posta elettronica",
            ],
            distance: 50,
        },
    ),
    (
        "Contact Information",
        "E.164 Phone Number",
        ContextEntry {
            keywords: &[
                "phone",
                "telephone",
                "tel",
                "mobile",
                "contact number",
                // French / Français
                "cellulaire",
                "numéro de téléphone",
                "portable",
                "tél",
                "téléphone",
                // ES/DE/IT/PT
                "cellulare",
                "celular",
                "handy",
                "kontaktnummer",
                "mobiltelefon",
                "móvil",
                "numero di contatto",
                "número de contacto",
                "número de contato",
                "telefon",
                "telefone",
                "telefono",
                "telemóvel",
                "teléfono",
            ],
            distance: 50,
        },
    ),
    (
        "Contact Information",
        "IPv4 Address",
        ContextEntry {
            keywords: &[
                "ip address",
                "ip",
                "server",
                "host",
                "network",
                // French / Français
                "adresse ip",
                "hôte",
                "réseau",
                "serveur",
            ],
            distance: 50,
        },
    ),
    (
        "Contact Information",
        "IPv6 Address",
        ContextEntry {
            keywords: &[
                "ip address",
                "ipv6",
                "server",
                "host",
                "network",
                // French / Français
                "adresse ip",
                "hôte",
                "réseau",
                "serveur",
            ],
            distance: 50,
        },
    ),
    (
        "Contact Information",
        "MAC Address",
        ContextEntry {
            keywords: &[
                "mac address",
                "hardware address",
                "physical address",
                "mac",
                // French / Français
                "adresse mac",
            ],
            distance: 50,
        },
    ),
    // Banking and Financial
    (
        "Banking and Financial",
        "IBAN Generic",
        ContextEntry {
            keywords: &[
                "iban",
                "international bank account number",
                "bank account",
                // French / Français
                "compte bancaire",
                "compte de banque",
                "numéro de compte bancaire international",
                // ES/DE/IT/PT
                "bankkonto",
                "conta bancaria",
                "conta bancária",
                "conto bancario",
                "cuenta bancaria",
                "internationale bankkontonummer",
                "numero di conto bancario internazionale",
                "número de conta bancária internacional",
                "número de cuenta bancaria internacional",
            ],
            distance: 50,
        },
    ),
    (
        "Banking and Financial",
        "SWIFT/BIC",
        ContextEntry {
            keywords: &[
                "swift",
                "bic",
                "bank identifier code",
                "swift code",
                "routing code",
                // French / Français
                "code d'identification bancaire",
            ],
            distance: 50,
        },
    ),
    (
        "Banking and Financial",
        "ABA Routing Number",
        ContextEntry {
            keywords: &[
                "routing number",
                "routing no",
                "aba",
                "aba routing",
                "transit routing",
                "bank routing",
                "rtn",
                // French / Français
                "numero de transit",
                "numéro de transit",
                "transit bancaire",
                // ES/DE/IT/PT
                "bankleitzahl",
                "blz",
                "codice di instradamento",
                "número de encaminhamento",
                "número de ruta",
            ],
            distance: 50,
        },
    ),
    (
        "Banking and Financial",
        "US Bank Account Number",
        ContextEntry {
            keywords: &[
                "account number",
                "account no",
                "bank account",
                "checking account",
                "savings account",
                "acct",
                "acct no",
                "deposit account",
                // French / Français
                "compte bancaire",
                "compte chèques",
                "compte d'épargne",
                "compte de banque",
                "compte de dépôt",
                "no de compte",
                "numero de compte",
                "numéro de compte",
                // ES/DE/IT/PT
                "bankkonto",
                "conta bancaria",
                "conta bancária",
                "conta corrente",
                "conta poupança",
                "conto bancario",
                "conto corrente",
                "conto di risparmio",
                "cuenta bancaria",
                "cuenta corriente",
                "cuenta de ahorro",
                "girokonto",
                "kontonummer",
                "numero da conta",
                "numero de cuenta",
                "numero di conto",
                "número da conta",
                "número de cuenta",
                "sparkonto",
            ],
            distance: 50,
        },
    ),
    (
        "Banking and Financial",
        "Canada Transit Number",
        ContextEntry {
            keywords: &[
                "transit number",
                "institution number",
                "canadian bank",
                "bank transit",
            ],
            distance: 50,
        },
    ),
    // Wire Transfer Data
    (
        "Wire Transfer Data",
        "Fedwire IMAD",
        ContextEntry {
            keywords: &[
                "imad",
                "input message accountability",
                "fedwire",
                "fed reference",
                "wire reference",
                // French / Français
                "référence de virement",
            ],
            distance: 50,
        },
    ),
    (
        "Wire Transfer Data",
        "CHIPS UID",
        ContextEntry {
            keywords: &[
                "chips",
                "chips uid",
                "chips transfer",
                "clearing house",
                "interbank payment",
            ],
            distance: 50,
        },
    ),
    (
        "Wire Transfer Data",
        "Wire Reference Number",
        ContextEntry {
            keywords: &[
                "wire reference",
                "wire transfer",
                "wire number",
                "remittance reference",
                "payment reference",
                "transfer reference",
                // French / Français
                "référence de virement",
                "virement",
                "virement bancaire",
                // ES/DE/IT/PT
                "banküberweisung",
                "bonifico",
                "bonifico bancario",
                "transferencia",
                "transferencia bancaria",
                "transferência bancária",
                "überweisung",
            ],
            distance: 50,
        },
    ),
    (
        "Wire Transfer Data",
        "ACH Trace Number",
        ContextEntry {
            keywords: &[
                "ach trace",
                "trace number",
                "trace id",
                "ach transaction",
                "ach payment",
                "nacha",
            ],
            distance: 50,
        },
    ),
    (
        "Wire Transfer Data",
        "ACH Batch Number",
        ContextEntry {
            keywords: &[
                "ach batch",
                "batch number",
                "batch id",
                "ach file",
                "nacha batch",
            ],
            distance: 50,
        },
    ),
    (
        "Wire Transfer Data",
        "SEPA Reference",
        ContextEntry {
            keywords: &[
                "sepa",
                "sepa reference",
                "end-to-end",
                "e2e reference",
                "sepa transfer",
                "sepa credit",
            ],
            distance: 50,
        },
    ),
    // Check and MICR Data
    (
        "Check and MICR Data",
        "MICR Line",
        ContextEntry {
            keywords: &[
                "micr",
                "magnetic ink",
                "check bottom",
                "cheque line",
                "micr line",
                "e13b",
            ],
            distance: 50,
        },
    ),
    (
        "Check and MICR Data",
        "Check Number",
        ContextEntry {
            keywords: &[
                "check number",
                "check no",
                "cheque number",
                "check#",
                "ck no",
                "check num",
            ],
            distance: 50,
        },
    ),
    (
        "Check and MICR Data",
        "Cashier Check Number",
        ContextEntry {
            keywords: &[
                "cashier check",
                "cashiers check",
                "certified check",
                "money order",
                "bank check",
                "official check",
            ],
            distance: 50,
        },
    ),
    // Securities Identifiers
    (
        "Securities Identifiers",
        "CUSIP",
        ContextEntry {
            // Securities-specific terms only. Generic words ("identifier",
            // "position", "holding", "asset", "portfolio", "equity",
            // "instrument", "settlement") put every 9-character run in an
            // ordinary sentence in reach of a 1-in-10 check digit: "your
            // account identifier is 130 692 544" reported a CUSIP at 0.90.
            keywords: &[
                "cusip",
                "committee on uniform securities",
                // CINS is the CUSIP numbering for non-North-American issuers:
                // the same 9-character layout and check digit.
                "cins",
                "cusip international numbering",
                "security identifier",
                "securities identifier",
                "bond cusip",
                "cusip number",
                "clearinghouse",
                "dtcc",
                "depository trust",
                "fixed income",
                "bond",
                "securities",
                "ticker",
                "issuance",
                "prospectus",
                "indenture",
                "maturity",
                "coupon",
                "face value",
                "par value",
            ],
            distance: 75,
        },
    ),
    (
        "Securities Identifiers",
        "ISIN",
        ContextEntry {
            keywords: &[
                "isin",
                "international securities",
                "securities identification",
                "isin code",
                "isin number",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "SEDOL",
        ContextEntry {
            keywords: &[
                "sedol",
                "stock exchange daily official list",
                "london stock",
                "uk securities",
                "security code",
                "stock code",
                "equity",
                "shares",
                "securities",
                "identifier",
                "british stock",
                "uk equity",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "FIGI",
        ContextEntry {
            keywords: &[
                "figi",
                "financial instrument global identifier",
                "bloomberg",
                "bbg",
                "openfigi",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "LEI",
        ContextEntry {
            keywords: &[
                "lei",
                "legal entity identifier",
                "gleif",
                "entity identifier",
                "lei code",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "Ticker Symbol",
        ContextEntry {
            keywords: &[
                "ticker",
                "stock symbol",
                "trading symbol",
                "nyse",
                "nasdaq",
                "equity symbol",
                "stock ticker",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "VALOR",
        ContextEntry {
            keywords: &[
                "valor",
                "valorennummer",
                "valoren",
                "six swiss exchange",
                "swiss exchange",
                "six group",
                "ch-isin",
                "swiss security",
                "swiss securities",
                "swissclear",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "WKN",
        ContextEntry {
            keywords: &[
                "wkn",
                "wertpapierkennnummer",
                "wertpapier-kenn-nummer",
                "german securities identification",
            ],
            distance: 50,
        },
    ),
    (
        "Securities Identifiers",
        "Reuters RIC",
        ContextEntry {
            keywords: &[
                "ric",
                "reuters instrument code",
                "reuters code",
                "refinitiv",
                "eikon",
            ],
            distance: 50,
        },
    ),
    // Loan and Mortgage Data
    (
        "Loan and Mortgage Data",
        "Loan Number",
        ContextEntry {
            keywords: &[
                "loan number",
                "loan no",
                "loan id",
                "loan account",
                "loan#",
                "lending number",
                // French / Français
                "compte de prêt",
                "numéro de prêt",
            ],
            distance: 50,
        },
    ),
    (
        "Loan and Mortgage Data",
        "MERS MIN",
        ContextEntry {
            keywords: &[
                "mers",
                "mortgage identification number",
                "min number",
                "mers min",
                "mortgage electronic",
            ],
            distance: 50,
        },
    ),
    (
        "Loan and Mortgage Data",
        "Universal Loan Identifier",
        ContextEntry {
            keywords: &[
                "uli",
                "universal loan identifier",
                "hmda",
                "loan identifier",
            ],
            distance: 50,
        },
    ),
    (
        "Loan and Mortgage Data",
        "LTV Ratio",
        ContextEntry {
            keywords: &[
                "ltv",
                "loan-to-value",
                "loan to value",
                "ltv ratio",
                "combined ltv",
                "cltv",
            ],
            distance: 50,
        },
    ),
    // Regulatory Identifiers
    (
        "Regulatory Identifiers",
        "SAR Filing Number",
        ContextEntry {
            keywords: &[
                "sar",
                "suspicious activity report",
                "sar filing",
                "sar number",
                "suspicious activity",
            ],
            distance: 50,
        },
    ),
    (
        "Regulatory Identifiers",
        "CTR Number",
        ContextEntry {
            keywords: &[
                "ctr",
                "currency transaction report",
                "ctr filing",
                "ctr number",
                "cash transaction",
            ],
            distance: 50,
        },
    ),
    (
        "Regulatory Identifiers",
        "AML Case ID",
        ContextEntry {
            keywords: &[
                "aml",
                "anti-money laundering",
                "money laundering",
                "aml case",
                "aml investigation",
                "bsa",
            ],
            distance: 50,
        },
    ),
    (
        "Regulatory Identifiers",
        "OFAC SDN Entry",
        ContextEntry {
            keywords: &[
                "ofac",
                "sdn",
                "specially designated",
                "sanctions",
                "ofac list",
                "blocked persons",
            ],
            distance: 50,
        },
    ),
    (
        "Regulatory Identifiers",
        "FinCEN Report Number",
        ContextEntry {
            keywords: &[
                "fincen",
                "financial crimes",
                "fincen report",
                "fincen filing",
                "bsa filing",
            ],
            distance: 50,
        },
    ),
    (
        "Regulatory Identifiers",
        "Compliance Case Number",
        ContextEntry {
            keywords: &[
                "compliance case",
                "investigation number",
                "regulatory case",
                "compliance id",
                "audit case",
                "examination number",
            ],
            distance: 50,
        },
    ),
    // Financial Crime Reports (AML/CFT filings — FinCEN SAR/CTR, FINTRAC STR/LCTR)
    (
        "Financial Crime Reports",
        "FinCEN SAR",
        ContextEntry {
            keywords: &[
                "fincen",
                "sar",
                "bsa",
                "bank secrecy act",
                "suspicious activity",
                "filing institution",
                "31 cfr 1020.320",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "FinCEN CTR",
        ContextEntry {
            keywords: &[
                "fincen",
                "ctr",
                "currency transaction",
                "cash transaction",
                "form 112",
                "bank secrecy act",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "SAR Confidentiality Notice",
        ContextEntry {
            keywords: &[
                "confidential",
                "prohibited from disclosing",
                "tipping off",
                "shall not disclose",
                "unlawful to disclose",
                "safe harbor",
                "no person shall notify",
            ],
            distance: 100,
        },
    ),
    (
        "Financial Crime Reports",
        "FINTRAC STR",
        ContextEntry {
            keywords: &[
                "fintrac",
                "canafe",
                "str",
                "pcmltfa",
                "reporting entity",
                "money laundering",
                "terrorist financing",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "FINTRAC LCTR",
        ContextEntry {
            keywords: &[
                "fintrac",
                "lctr",
                "large cash transaction",
                "reporting entity",
                "10,000",
                "cash receipt",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "Reasonable Grounds To Suspect",
        ContextEntry {
            keywords: &[
                "fintrac",
                "str",
                "suspicious transaction",
                "money laundering",
                "terrorist financing",
                "pcmltfa",
                "reporting entity",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "FinCEN Form 8300",
        ContextEntry {
            keywords: &[
                "form 8300",
                "cash payments",
                "trade or business",
                "irs",
                "fincen",
                "10,000",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "FINTRAC EFTR",
        ContextEntry {
            keywords: &[
                "fintrac",
                "eftr",
                "electronic funds transfer",
                "reporting entity",
                "international",
                "10,000",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "FINTRAC Terrorist Property Report",
        ContextEntry {
            keywords: &[
                "fintrac",
                "terrorist property",
                "terrorist financing",
                "criminal code",
                "listed person",
                "reporting entity",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "AUSTRAC SMR",
        ContextEntry {
            keywords: &[
                "austrac",
                "smr",
                "suspicious matter",
                "aml/ctf",
                "reporting entity",
                "designated service",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "AUSTRAC TTR",
        ContextEntry {
            keywords: &[
                "austrac",
                "ttr",
                "threshold transaction",
                "aml/ctf",
                "10,000",
                "physical currency",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "AUSTRAC Regime",
        ContextEntry {
            keywords: &[
                "austrac",
                "aml/ctf act",
                "ifti",
                "international funds transfer",
                "designated service",
                "money laundering",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Crime Reports",
        "UK NCA SAR",
        ContextEntry {
            keywords: &[
                "nca",
                "ukfiu",
                "daml",
                "defence against money laundering",
                "proceeds of crime act",
                "poca",
                "consent",
            ],
            distance: 100,
        },
    ),
    // Banking Authentication
    (
        "Banking Authentication",
        "PIN Block",
        ContextEntry {
            keywords: &[
                "pin block",
                "encrypted pin",
                "pin encryption",
                "iso 9564",
                "pin format",
            ],
            distance: 50,
        },
    ),
    (
        "Banking Authentication",
        "HSM Key",
        ContextEntry {
            keywords: &[
                "hsm",
                "hardware security module",
                "hsm key",
                "master key",
                "key material",
            ],
            distance: 50,
        },
    ),
    (
        "Banking Authentication",
        "Encryption Key",
        ContextEntry {
            keywords: &[
                "kek",
                "zmk",
                "tmk",
                "zone master key",
                "key encrypting",
                "terminal master key",
                "transport key",
                "working key",
            ],
            distance: 50,
        },
    ),
    // Customer Financial Data
    (
        "Customer Financial Data",
        "Account Balance",
        ContextEntry {
            keywords: &[
                "balance",
                "account balance",
                "available balance",
                "current balance",
                "ledger balance",
                "closing balance",
                // French / Français
                "solde",
                "solde courant",
                "solde disponible",
                "solde du compte",
                // ES/DE/IT/PT
                "guthaben",
                "kontostand",
                "saldo",
                "saldo da conta",
                "saldo de cuenta",
                "saldo del conto",
            ],
            distance: 50,
        },
    ),
    (
        "Customer Financial Data",
        "Balance with Currency Code",
        ContextEntry {
            keywords: &[
                "balance",
                "amount",
                "total",
                "funds",
                "available",
                "ledger",
                // Account Balance's compound phrases, repeated here on
                // purpose. Keyword search is leftmost-longest, so in
                // "Available balance: USD 12,345.67" the longer phrase is the
                // only hit recorded and the "balance" inside it never
                // reaches this pattern. A keyword listed under both patterns
                // is credited to both. (Searching with overlaps instead fixed
                // this and broke 48 conformance cases: generic patterns
                // picked up "email" from inside "edu email" and outranked
                // the specific one.)
                "account balance",
                "available balance",
                "current balance",
                "ledger balance",
                "closing balance",
                // French / Français
                "solde",
                "solde courant",
                "solde disponible",
                "solde du compte",
                // ES/DE/IT/PT
                "guthaben",
                "kontostand",
                "saldo",
                "saldo da conta",
                "saldo de cuenta",
                "saldo del conto",
            ],
            distance: 50,
        },
    ),
    (
        "Customer Financial Data",
        "Income Amount",
        ContextEntry {
            keywords: &[
                "income",
                "salary",
                "annual income",
                "monthly income",
                "gross income",
                "net income",
                "compensation",
                "wages",
                "earnings",
                // French / Français
                "revenu annuel",
                "revenu brut",
                "revenu mensuel",
                "revenu net",
                "salaire",
                // ES/DE/IT/PT
                "einkommen",
                "gehalt",
                "ingreso",
                "reddito",
                "renda",
                "rendimento",
                "renta",
                "salario",
                "salário",
                "stipendio",
                "sueldo",
            ],
            distance: 50,
        },
    ),
    (
        "Customer Financial Data",
        "DTI Ratio",
        ContextEntry {
            keywords: &[
                "dti",
                "debt-to-income",
                "debt to income",
                "dti ratio",
                "debt ratio",
            ],
            distance: 50,
        },
    ),
    // Internal Banking References
    (
        "Internal Banking References",
        "Internal Account Ref",
        ContextEntry {
            keywords: &[
                "internal reference",
                "account reference",
                "internal id",
                "system id",
                "core banking id",
            ],
            distance: 50,
        },
    ),
    (
        "Internal Banking References",
        "Teller ID",
        ContextEntry {
            keywords: &[
                "teller id",
                "teller number",
                "officer id",
                "banker id",
                "employee id",
                "user id",
                // French / Français
                "matricule",
                "numéro d'employé",
                // ES/DE/IT/PT
                "id de empleado",
                "matricola",
                "matrícula",
                "mitarbeiternummer",
                "numero dipendente",
                "número de empleado",
                "número do funcionário",
                "personalnummer",
            ],
            distance: 50,
        },
    ),
    // PCI Sensitive Data
    (
        "PCI Sensitive Data",
        "Cardholder Name Pattern",
        ContextEntry {
            keywords: &[
                "cardholder",
                "cardholder name",
                "name on card",
                "card holder",
                "card member",
                // French / Français
                "détenteur de carte",
                "membre de la carte",
                "nom du titulaire",
                "nom sur la carte",
                "titulaire de la carte",
                // ES/DE/IT/PT
                "karteninhaber",
                "titolare della carta",
                "titular de la tarjeta",
                "titular do cartão",
            ],
            distance: 30,
        },
    ),
    // Cryptocurrency
    (
        "Cryptocurrency",
        "Bitcoin Address (Legacy)",
        ContextEntry {
            keywords: &["bitcoin", "btc", "wallet", "crypto"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Bitcoin Address (Bech32)",
        ContextEntry {
            keywords: &["bitcoin", "btc", "segwit", "wallet"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Ethereum Address",
        ContextEntry {
            keywords: &["ethereum", "eth", "ether", "wallet", "crypto"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Litecoin Address",
        ContextEntry {
            keywords: &["litecoin", "ltc", "wallet"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Bitcoin Cash Address",
        ContextEntry {
            keywords: &["bitcoin cash", "bch", "wallet"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Monero Address",
        ContextEntry {
            keywords: &["monero", "xmr", "wallet"],
            distance: 50,
        },
    ),
    (
        "Cryptocurrency",
        "Ripple Address",
        ContextEntry {
            keywords: &["ripple", "xrp", "wallet"],
            distance: 50,
        },
    ),
    // Vehicle Identification
    (
        "Vehicle Identification",
        "VIN",
        ContextEntry {
            keywords: &[
                "vin",
                "vehicle identification",
                "vehicle id",
                "chassis number",
                "vehicle number",
                "chassis no",
                "fahrgestellnummer",
                "fahrzeug-identifizierungsnummer",
                "numéro de châssis",
                "numero de chassis",
                "número de bastidor",
                "numero de bastidor",
                "numero di telaio",
            ],
            distance: 50,
        },
    ),
    // Dates
    (
        "Dates",
        "Date ISO",
        ContextEntry {
            keywords: &[
                "date of birth",
                "dob",
                "birth date",
                "birthday",
                "born on",
                "born",
                "birthdate",
                // French / Français
                "anniversaire",
                "date de naissance",
                "né le",
                "née le",
                // ES/DE/IT/PT
                "aniversário",
                "compleanno",
                "cumpleaños",
                "data de nascimento",
                "data di nascita",
                "fecha de nacimiento",
                "geboren am",
                "geburtsdatum",
                "geburtstag",
                "nacida el",
                "nacido el",
                "nascida em",
                "nascido em",
                "nata il",
                "nato il",
                "geboortedatum",
                "doğum tarihi",
                "dogum tarihi",
                "data urodzenia",
                "födelsedatum",
                "fødselsdato",
                "syntymäaika",
                "дата рождения",
                "дата на раждане",
                "生年月日",
                "出生日期",
                "تاريخ الميلاد",
                "geb.",
                "születési dátum",
                "születési idő",
                "datum narození",
                "datum rođenja",
                "ημερομηνία γέννησης",
                "data naşterii",
                "data nașterii",
                "sünniaeg",
                "gimimo data",
                "dzimšanas datums",
            ],
            distance: 50,
        },
    ),
    (
        "Dates",
        "Date US",
        ContextEntry {
            keywords: &[
                "date of birth",
                "dob",
                "birth date",
                "birthday",
                "born on",
                "born",
                "birthdate",
                // French / Français
                "anniversaire",
                "date de naissance",
                "né le",
                "née le",
                // ES/DE/IT/PT
                "aniversário",
                "compleanno",
                "cumpleaños",
                "data de nascimento",
                "data di nascita",
                "fecha de nacimiento",
                "geboren am",
                "geburtsdatum",
                "geburtstag",
                "nacida el",
                "nacido el",
                "nascida em",
                "nascido em",
                "nata il",
                "nato il",
                "geboortedatum",
                "doğum tarihi",
                "dogum tarihi",
                "data urodzenia",
                "födelsedatum",
                "fødselsdato",
                "syntymäaika",
                "дата рождения",
                "дата на раждане",
                "生年月日",
                "出生日期",
                "تاريخ الميلاد",
                "geb.",
                "születési dátum",
                "születési idő",
                "datum narození",
                "datum rođenja",
                "ημερομηνία γέννησης",
                "data naşterii",
                "data nașterii",
                "sünniaeg",
                "gimimo data",
                "dzimšanas datums",
            ],
            distance: 50,
        },
    ),
    (
        "Dates",
        "Date EU",
        ContextEntry {
            keywords: &[
                "date of birth",
                "dob",
                "birth date",
                "birthday",
                "born on",
                "born",
                "birthdate",
                // French / Français
                "anniversaire",
                "date de naissance",
                "né le",
                "née le",
                // ES/DE/IT/PT
                "aniversário",
                "compleanno",
                "cumpleaños",
                "data de nascimento",
                "data di nascita",
                "fecha de nacimiento",
                "geboren am",
                "geburtsdatum",
                "geburtstag",
                "nacida el",
                "nacido el",
                "nascida em",
                "nascido em",
                "nata il",
                "nato il",
                "geboortedatum",
                "doğum tarihi",
                "dogum tarihi",
                "data urodzenia",
                "födelsedatum",
                "fødselsdato",
                "syntymäaika",
                "дата рождения",
                "дата на раждане",
                "生年月日",
                "出生日期",
                "تاريخ الميلاد",
                "geb.",
                "születési dátum",
                "születési idő",
                "datum narození",
                "datum rođenja",
                "ημερομηνία γέννησης",
                "data naşterii",
                "data nașterii",
                "sünniaeg",
                "gimimo data",
                "dzimšanas datums",
            ],
            distance: 50,
        },
    ),
    // URLs with Credentials
    (
        "URLs with Credentials",
        "URL with Password",
        ContextEntry {
            keywords: &["url", "link", "endpoint", "connection", "connect"],
            distance: 80,
        },
    ),
    (
        "URLs with Credentials",
        "URL with Token",
        ContextEntry {
            keywords: &["url", "link", "endpoint", "api", "callback"],
            distance: 80,
        },
    ),
    // Generic Secrets
    (
        "Generic Secrets",
        "Bearer Token",
        ContextEntry {
            keywords: &["authorization", "bearer", "auth token"],
            distance: 80,
        },
    ),
    (
        "Generic Secrets",
        "JWT Token",
        ContextEntry {
            keywords: &[
                "jwt",
                "json web token",
                "auth",
                "token",
                // French / Français
                "jeton",
                // ES/DE/IT/PT
                "zugriffstoken",
            ],
            distance: 80,
        },
    ),
    (
        "Generic Secrets",
        "Private Key",
        ContextEntry {
            keywords: &[
                "private key",
                "rsa",
                "ssh key",
                "pem",
                // French / Français
                "clé privée",
                // ES/DE/IT/PT
                "chave privada",
                "chiave privata",
                "clave privada",
                "privater schlüssel",
            ],
            distance: 80,
        },
    ),
    (
        "Generic Secrets",
        "Generic API Key",
        ContextEntry {
            keywords: &[
                "api key",
                "api_key",
                "apikey",
                "api secret",
                // French / Français
                "clé api",
                // ES/DE/IT/PT
                "api-schlüssel",
                "chave api",
                "chave de api",
                "chiave api",
                "clave api",
                "clave de api",
            ],
            distance: 80,
        },
    ),
    (
        "Generic Secrets",
        "Generic Secret Assignment",
        ContextEntry {
            keywords: &[
                "password",
                "secret",
                "credential",
                "passwd",
                // French / Français
                "identifiant",
                "justificatif",
                "mot de passe",
                // ES/DE/IT/PT
                "anmeldedaten",
                "contrasena",
                "contraseña",
                "credencial",
                "credenziali",
                "geheim",
                "kennwort",
                "passwort",
                "secreto",
                "segredo",
                "segreto",
                "senha",
                "zugangsdaten",
            ],
            distance: 80,
        },
    ),
    (
        "Generic Secrets",
        "Database Connection String",
        ContextEntry {
            keywords: &[
                "database",
                "db connection",
                "connection string",
                "mongodb",
                "postgres",
                "mysql",
                "redis",
                // French / Français
                "base de données",
                "chaîne de connexion",
                // ES/DE/IT/PT
                "banca dati",
                "banco de dados",
                "base de datos",
                "cadena de conexión",
                "datenbank",
                "string de conexão",
                "stringa di connessione",
                "verbindungszeichenfolge",
            ],
            distance: 80,
        },
    ),
    // Personal Identifiers
    (
        "Personal Identifiers",
        "Date of Birth",
        ContextEntry {
            keywords: &[
                "date of birth",
                "dob",
                "born on",
                "birth date",
                "birthday",
                "birthdate",
                "d.o.b",
                // French / Français
                "anniversaire",
                "date de naissance",
                "né le",
                "née le",
                // ES/DE/IT/PT
                "aniversário",
                "compleanno",
                "cumpleaños",
                "data de nascimento",
                "data di nascita",
                "fecha de nacimiento",
                "geboren am",
                "geburtsdatum",
                "geburtstag",
                "nacida el",
                "nacido el",
                "nascida em",
                "nascido em",
                "nata il",
                "nato il",
                "geboortedatum",
                "doğum tarihi",
                "dogum tarihi",
                "data urodzenia",
                "födelsedatum",
                "fødselsdato",
                "syntymäaika",
                "дата рождения",
                "дата на раждане",
                "生年月日",
                "出生日期",
                "تاريخ الميلاد",
                "geb.",
                "születési dátum",
                "születési idő",
                "datum narození",
                "datum rođenja",
                "ημερομηνία γέννησης",
                "data naşterii",
                "data nașterii",
                "sünniaeg",
                "gimimo data",
                "dzimšanas datums",
            ],
            distance: 30,
        },
    ),
    (
        "Personal Identifiers",
        "Gender Marker",
        ContextEntry {
            keywords: &[
                "gender",
                "sex",
                "identified as",
                "gender identity",
                "biological sex",
                // French / Français
                "genre",
                "sexe",
                // ES/DE/IT/PT
                "genere",
                "genero",
                "geschlecht",
                "género",
                "gênero",
                "sesso",
                "sexo",
            ],
            distance: 30,
        },
    ),
    // Geolocation
    (
        "Geolocation",
        "GPS Coordinates",
        ContextEntry {
            keywords: &[
                "latitude",
                "longitude",
                "lat",
                "lng",
                "lon",
                "coordinates",
                "gps",
                "geolocation",
                "location",
                "coord",
            ],
            distance: 50,
        },
    ),
    (
        "Geolocation",
        "GPS DMS",
        ContextEntry {
            keywords: &[
                "latitude",
                "longitude",
                "coordinates",
                "gps",
                "dms",
                "degrees minutes seconds",
            ],
            distance: 50,
        },
    ),
    (
        "Geolocation",
        "Geohash",
        ContextEntry {
            keywords: &["geohash", "geo hash", "location hash"],
            distance: 50,
        },
    ),
    // Postal Codes
    (
        "Postal Codes",
        "US ZIP+4 Code",
        ContextEntry {
            keywords: &[
                "zip",
                "zip code",
                "zipcode",
                "postal code",
                "mailing address",
                "zip+4",
            ],
            distance: 50,
        },
    ),
    (
        "Postal Codes",
        "UK Postcode",
        ContextEntry {
            keywords: &["postcode", "post code", "postal code", "uk address"],
            distance: 50,
        },
    ),
    (
        "Postal Codes",
        "Canada Postal Code",
        ContextEntry {
            keywords: &["postal code", "code postal", "canadian address"],
            distance: 50,
        },
    ),
    (
        "Postal Codes",
        "Japan Postal Code",
        ContextEntry {
            keywords: &["postal code", "yubin bangou", "japanese address"],
            distance: 50,
        },
    ),
    (
        "Postal Codes",
        "Brazil CEP",
        ContextEntry {
            keywords: &["cep", "codigo postal", "brazilian address"],
            distance: 50,
        },
    ),
    // Device Identifiers
    (
        "Device Identifiers",
        "IMEI",
        ContextEntry {
            keywords: &[
                "imei",
                "international mobile equipment identity",
                "device imei",
                "handset id",
                "phone imei",
                "equipment identity",
            ],
            distance: 50,
        },
    ),
    (
        "Device Identifiers",
        "IMEISV",
        ContextEntry {
            keywords: &[
                "imeisv",
                "imei software version",
                "imei sv",
                "software version number",
            ],
            distance: 50,
        },
    ),
    (
        "Device Identifiers",
        "MEID",
        ContextEntry {
            keywords: &[
                "meid",
                "mobile equipment identifier",
                "cdma device",
                "equipment id",
            ],
            distance: 50,
        },
    ),
    (
        "Device Identifiers",
        "ICCID",
        ContextEntry {
            keywords: &[
                "iccid",
                "sim card number",
                "sim number",
                "integrated circuit card",
                "sim id",
                "sim serial",
            ],
            distance: 50,
        },
    ),
    (
        "Device Identifiers",
        "IDFA/IDFV",
        ContextEntry {
            keywords: &[
                "idfa",
                "idfv",
                "advertising identifier",
                "identifier for advertisers",
                "vendor identifier",
                "apple device id",
            ],
            distance: 50,
        },
    ),
    // Medical Identifiers
    (
        "Medical Identifiers",
        "Health Plan ID",
        ContextEntry {
            keywords: &[
                "health plan",
                "insurance id",
                "beneficiary",
                "member id",
                "subscriber id",
                // French / Français
                "bénéficiaire",
                "no d'assurance",
                "numéro d'abonné",
                "numéro d'assurance",
                "numéro de membre",
                "régime d'assurance maladie",
                "régime de santé",
                // ES/DE/IT/PT
                "assicurazione sanitaria",
                "begunstigter",
                "begünstigter",
                "beneficiario",
                "gesundheitsplan",
                "krankenversicherung",
                "numero de seguro",
                "numero di assicurazione",
                "número de seguro",
                "número do seguro",
                "piano sanitario",
                "plan de salud",
                "plano de saude",
                "plano de saúde",
                "seguro de salud",
                "versicherungsnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Medical Identifiers",
        "DEA Number",
        ContextEntry {
            keywords: &[
                "dea",
                "dea number",
                "drug enforcement",
                "prescriber",
                "controlled substance",
                // French / Français
                "contrôle des drogues",
            ],
            distance: 50,
        },
    ),
    (
        "Medical Identifiers",
        "ICD-10 Code",
        ContextEntry {
            keywords: &[
                "icd",
                "icd-10",
                "diagnosis code",
                "diagnostic code",
                "condition code",
                "icd code",
                // French / Français
                "code de diagnostic",
                // ES/DE/IT/PT
                "codice di diagnosi",
                "código de diagnóstico",
                "diagnosecode",
                "diagnoseschlüssel",
            ],
            distance: 50,
        },
    ),
    (
        "Medical Identifiers",
        "NDC Code",
        ContextEntry {
            keywords: &[
                "ndc",
                "national drug code",
                "drug code",
                "medication code",
                "pharmaceutical",
                // French / Français
                "code de médicament",
                "code national de médicament",
            ],
            distance: 50,
        },
    ),
    (
        "Medical Identifiers",
        "Medical Record Number",
        ContextEntry {
            keywords: &[
                "mrn",
                "medical record",
                "patient id",
                "patient number",
                "chart number",
                "medical id",
                "health record",
                // French / Français
                "dossier médical",
                "numéro de dossier",
                "identifiant patient",
            ],
            distance: 50,
        },
    ),
    // Insurance Identifiers
    (
        "Insurance Identifiers",
        "Insurance Policy Number",
        ContextEntry {
            keywords: &[
                "policy number",
                "policy no",
                "insurance policy",
                "policy id",
                "coverage number",
                "policy#",
                // French / Français
                "no de police",
                "numéro de police",
                "police d'assurance",
                // ES/DE/IT/PT
                "apolice de seguro",
                "apólice de seguro",
                "numero da apolice",
                "numero de poliza",
                "numero di polizza",
                "número da apólice",
                "número de póliza",
                "policennummer",
                "poliza de seguro",
                "polizza assicurativa",
                "póliza de seguro",
                "versicherungsnummer",
                "versicherungspolice",
            ],
            distance: 50,
        },
    ),
    (
        "Insurance Identifiers",
        "Insurance Claim Number",
        ContextEntry {
            keywords: &[
                "claim number",
                "claim no",
                "claim id",
                "claim#",
                "claims reference",
                "incident number",
                // French / Français
                "no de réclamation",
                "numéro de réclamation",
                // ES/DE/IT/PT
                "antragsnummer",
                "numero de reclamo",
                "numero di sinistro",
                "número de reclamo",
                "número de sinistro",
                "schadensnummer",
            ],
            distance: 50,
        },
    ),
    // Authentication Tokens
    (
        "Authentication Tokens",
        "Session ID",
        ContextEntry {
            keywords: &[
                "session id",
                "session_id",
                "sessionid",
                "sess_id",
                "session token",
                "phpsessid",
                "jsessionid",
                "asp.net_sessionid",
            ],
            distance: 50,
        },
    ),
    // Social Media Identifiers
    (
        "Social Media Identifiers",
        "Twitter Handle",
        ContextEntry {
            keywords: &[
                "twitter",
                "tweet",
                "x.com",
                "twitter handle",
                "twitter username",
                "follow",
            ],
            distance: 50,
        },
    ),
    (
        "Social Media Identifiers",
        "Hashtag",
        ContextEntry {
            keywords: &["hashtag", "tagged", "trending", "topic"],
            distance: 50,
        },
    ),
    // Education Identifiers
    (
        "Education Identifiers",
        "EDU Email",
        ContextEntry {
            keywords: &[
                "student email",
                "edu email",
                "university email",
                "academic email",
                "school email",
                "college email",
            ],
            distance: 50,
        },
    ),
    // Legal Identifiers
    (
        "Legal Identifiers",
        "US Federal Case Number",
        ContextEntry {
            keywords: &[
                "case number",
                "case no",
                "docket",
                "civil action",
                "case#",
                "filing number",
            ],
            distance: 50,
        },
    ),
    (
        "Legal Identifiers",
        "Court Docket Number",
        ContextEntry {
            keywords: &[
                "docket number",
                "docket no",
                "court case",
                "case file",
                "case reference",
                "court number",
            ],
            distance: 50,
        },
    ),
    // Employment Identifiers
    (
        "Employment Identifiers",
        "Employee ID",
        ContextEntry {
            keywords: &[
                "employee id",
                "employee number",
                "emp id",
                "staff id",
                "personnel number",
                "emp no",
                "worker id",
                "badge number",
                // French / Français
                "matricule",
                "numéro d'employé",
                "numéro du personnel",
                // ES/DE/IT/PT
                "id de empleado",
                "matricola",
                "matrícula",
                "mitarbeiternummer",
                "numero dipendente",
                "número de empleado",
                "número do funcionário",
                "personalnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Employment Identifiers",
        "Work Permit Number",
        ContextEntry {
            keywords: &[
                "work permit",
                "work visa",
                "employment authorization",
                "ead",
                "labor permit",
                "work authorization",
                // French / Français
                "autorisation de travail",
                "permis de travail",
                // ES/DE/IT/PT
                "arbeitserlaubnis",
                "arbeitsgenehmigung",
                "autorização de trabalho",
                "permesso di lavoro",
                "permiso de trabajo",
                "permissão de trabalho",
            ],
            distance: 50,
        },
    ),
    // Biometric Identifiers
    (
        "Biometric Identifiers",
        "Biometric Hash",
        ContextEntry {
            keywords: &[
                "biometric",
                "fingerprint hash",
                "fingerprint",
                "facial recognition",
                "iris scan",
                "palm print",
                "voiceprint",
                "retina scan",
            ],
            distance: 50,
        },
    ),
    (
        "Biometric Identifiers",
        "Biometric Template ID",
        ContextEntry {
            keywords: &[
                "biometric template",
                "facial template",
                "fingerprint template",
                "enrollment id",
                "biometric id",
            ],
            distance: 50,
        },
    ),
    // Property Identifiers
    (
        "Property Identifiers",
        "Parcel Number",
        ContextEntry {
            keywords: &[
                "parcel number",
                "apn",
                "assessor parcel",
                "parcel id",
                "lot number",
                "property id",
            ],
            distance: 50,
        },
    ),
    (
        "Property Identifiers",
        "Title Deed Number",
        ContextEntry {
            keywords: &[
                "title number",
                "deed number",
                "deed of trust",
                "title deed",
                "land title",
                "property title",
            ],
            distance: 50,
        },
    ),
    // Supervisory Information
    (
        "Supervisory Information",
        "Supervisory Controlled",
        ContextEntry {
            keywords: &[
                "supervisory",
                "controlled",
                "occ",
                "fdic",
                "federal reserve",
                "regulator",
                "examination",
            ],
            distance: 80,
        },
    ),
    (
        "Supervisory Information",
        "Supervisory Confidential",
        ContextEntry {
            keywords: &[
                "supervisory",
                "confidential",
                "regulator",
                "examination",
                "bank examination",
                // French / Français
                "confidentiel",
                "confidentielle",
                // ES/DE/IT/PT
                "confidencial",
                "confidenziale",
                "riservato",
                "vertraulich",
            ],
            distance: 80,
        },
    ),
    (
        "Supervisory Information",
        "CSI",
        ContextEntry {
            keywords: &[
                "confidential supervisory",
                "csi",
                "examination report",
                "regulatory report",
                "supervisory letter",
            ],
            distance: 80,
        },
    ),
    (
        "Supervisory Information",
        "Non-Public Supervisory",
        ContextEntry {
            keywords: &[
                "non-public",
                "supervisory",
                "regulatory",
                "examination",
                "not for release",
            ],
            distance: 80,
        },
    ),
    (
        "Supervisory Information",
        "Restricted Supervisory",
        ContextEntry {
            keywords: &[
                "restricted",
                "supervisory",
                "regulatory",
                "compliance",
                "enforcement",
                // French / Français
                "accès restreint",
                "restreint",
                "restreinte",
                // ES/DE/IT/PT
                "beschränkt",
                "eingeschränkt",
                "limitato",
                "restringida",
                "restringido",
                "restrita",
                "restrito",
                "riservato",
            ],
            distance: 80,
        },
    ),
    (
        "Supervisory Information",
        "Examination Findings",
        ContextEntry {
            keywords: &[
                "examination",
                "mra",
                "mria",
                "findings",
                "regulatory",
                "corrective action",
                "consent order",
            ],
            distance: 80,
        },
    ),
    // Privileged Information
    (
        "Privileged Information",
        "Attorney-Client Privilege",
        ContextEntry {
            keywords: &[
                "attorney",
                "client",
                "privilege",
                "legal counsel",
                "law firm",
                "privileged communication",
                // French / Français
                "avocat",
                "avocate",
                "privilège",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "privileg",
                "privilegio",
                "privilégio",
                "rechtsanwalt",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Privileged and Confidential",
        ContextEntry {
            keywords: &[
                "privileged",
                "confidential",
                "legal",
                "attorney",
                "counsel",
                // French / Français
                "avocat",
                "avocate",
                "confidentiel",
                "confidentielle",
                "conseiller juridique",
                "juridique",
                "légal",
                "privilégié",
                "privilégiée",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "confidencial",
                "confidenziale",
                "giuridico",
                "juridico",
                "juristisch",
                "jurídico",
                "legale",
                "rechtlich",
                "rechtsanwalt",
                "riservato",
                "vertraulich",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Work Product",
        ContextEntry {
            keywords: &[
                "work product",
                "attorney",
                "litigation",
                "legal",
                "prepared in anticipation",
                // French / Français
                "avocat",
                "avocate",
                "contentieux",
                "juridique",
                "litige",
                "légal",
                "produit du travail",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "giuridico",
                "juridico",
                "juristisch",
                "jurídico",
                "legale",
                "litigio",
                "litígio",
                "prozess",
                "rechtlich",
                "rechtsanwalt",
                "rechtsstreit",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Privileged Information",
        ContextEntry {
            keywords: &[
                "privileged",
                "legal",
                "attorney",
                "counsel",
                "protected",
                // French / Français
                "avocat",
                "avocate",
                "conseiller juridique",
                "juridique",
                "légal",
                "privilégié",
                "privilégiée",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "giuridico",
                "juridico",
                "juristisch",
                "jurídico",
                "legale",
                "rechtlich",
                "rechtsanwalt",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Legal Privilege",
        ContextEntry {
            keywords: &[
                "legal",
                "privilege",
                "attorney",
                "counsel",
                "protected communication",
                // French / Français
                "avocat",
                "avocate",
                "conseiller juridique",
                "juridique",
                "légal",
                "privilège",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "giuridico",
                "juridico",
                "juristisch",
                "jurídico",
                "legale",
                "privileg",
                "privilegio",
                "privilégio",
                "rechtlich",
                "rechtsanwalt",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Litigation Hold",
        ContextEntry {
            keywords: &[
                "litigation",
                "legal hold",
                "preservation",
                "hold notice",
                "document retention",
                // French / Français
                "contentieux",
                "litige",
                "mise en suspens juridique",
                // ES/DE/IT/PT
                "blocco legale",
                "litigio",
                "litígio",
                "prozess",
                "rechtliche aufbewahrungspflicht",
                "rechtsstreit",
                "retención legal",
                "retenção legal",
            ],
            distance: 100,
        },
    ),
    (
        "Privileged Information",
        "Protected by Privilege",
        ContextEntry {
            keywords: &[
                "privilege",
                "protected",
                "attorney",
                "legal",
                "exempt from disclosure",
                // French / Français
                "avocat",
                "avocate",
                "juridique",
                "légal",
                "privilège",
                // ES/DE/IT/PT
                "abogada",
                "abogado",
                "advogada",
                "advogado",
                "anwalt",
                "avvocata",
                "avvocato",
                "giuridico",
                "juridico",
                "juristisch",
                "jurídico",
                "legale",
                "privileg",
                "privilegio",
                "privilégio",
                "rechtlich",
                "rechtsanwalt",
            ],
            distance: 100,
        },
    ),
    // Data Classification Labels
    (
        "Data Classification Labels",
        "Top Secret",
        ContextEntry {
            keywords: &[
                "classified",
                "top secret",
                "ts",
                "sci",
                "national security",
                "clearance",
                // French / Français
                "classifié",
                "classifiée",
                "très secret",
                "ultra secret",
                // ES/DE/IT/PT
                "als verschlusssache eingestuft",
                "alto secreto",
                "clasificada",
                "clasificado",
                "classificada",
                "classificado",
                "classificata",
                "classificato",
                "eingestuft",
                "segretissimo",
                "streng geheim",
                "ultra secreto",
                "ultrasecreto",
                "ultrassecreto",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "Secret Classification",
        ContextEntry {
            keywords: &[
                "classified",
                "secret",
                "national security",
                "clearance",
                "noforn",
                // French / Français
                "classifié",
                "classifiée",
                // ES/DE/IT/PT
                "als verschlusssache eingestuft",
                "clasificada",
                "clasificado",
                "classificada",
                "classificado",
                "classificata",
                "classificato",
                "eingestuft",
                "geheim",
                "secreto",
                "segredo",
                "segreto",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "Confidential Classification",
        ContextEntry {
            keywords: &[
                "classified",
                "confidential",
                "national security",
                "government",
                // French / Français
                "classifié",
                "classifiée",
                "confidentiel",
                "confidentielle",
                // ES/DE/IT/PT
                "als verschlusssache eingestuft",
                "clasificada",
                "clasificado",
                "classificada",
                "classificado",
                "classificata",
                "classificato",
                "confidencial",
                "confidenziale",
                "eingestuft",
                "riservato",
                "vertraulich",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "FOUO",
        ContextEntry {
            keywords: &[
                "official use",
                "fouo",
                "government",
                "not for public release",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "CUI",
        ContextEntry {
            keywords: &[
                "cui",
                "controlled unclassified",
                "sensitive information",
                "marking",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "SBU",
        ContextEntry {
            keywords: &["sensitive", "unclassified", "sbu", "government"],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "LES",
        ContextEntry {
            keywords: &[
                "law enforcement",
                "sensitive",
                "les",
                "police",
                "investigation",
            ],
            distance: 100,
        },
    ),
    (
        "Data Classification Labels",
        "NOFORN",
        ContextEntry {
            keywords: &[
                "noforn",
                "foreign nationals",
                "not releasable",
                "classification",
            ],
            distance: 100,
        },
    ),
    // Traffic Light Protocol (FIRST.org TLP 2.0).
    // The TLP regex already matches a well-defined token — keyword
    // entries are here so the scanner's Aho-Corasick index carries
    // TLP vocabulary for has_context annotation and so the admin
    // console's 'keywords per pattern' view isn't empty for TLP.
    // All six variants share the same vocabulary; keyword lists are
    // short because TLP itself is the distinguishing token.
    (
        "Traffic Light Protocol",
        "TLP:RED",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "sharing restriction",
                "handling",
                "first.org",
            ],
            distance: 80,
        },
    ),
    (
        "Traffic Light Protocol",
        "TLP:AMBER+STRICT",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "sharing restriction",
                "handling",
                "first.org",
                "strict",
            ],
            distance: 80,
        },
    ),
    (
        "Traffic Light Protocol",
        "TLP:AMBER",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "sharing restriction",
                "handling",
                "first.org",
            ],
            distance: 80,
        },
    ),
    (
        "Traffic Light Protocol",
        "TLP:GREEN",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "community",
                "handling",
                "first.org",
            ],
            distance: 80,
        },
    ),
    (
        "Traffic Light Protocol",
        "TLP:CLEAR",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "handling",
                "first.org",
            ],
            distance: 80,
        },
    ),
    (
        "Traffic Light Protocol",
        "TLP:WHITE",
        ContextEntry {
            keywords: &[
                "tlp",
                "traffic light protocol",
                "classification",
                "marking",
                "public",
                "handling",
                "first.org",
            ],
            distance: 80,
        },
    ),
    // Corporate Classification
    (
        "Corporate Classification",
        "Internal Only",
        ContextEntry {
            keywords: &[
                "internal",
                "company",
                "employees only",
                "staff only",
                "not for external",
                // French / Français
                "employés seulement",
                "interne",
                "ne pas diffuser à l'externe",
                "réservé aux employés",
                // ES/DE/IT/PT
                "intern",
                "interna",
                "interno",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Restricted",
        ContextEntry {
            keywords: &[
                "restricted",
                "limited distribution",
                "access controlled",
                "need to know",
                // French / Français
                "accès restreint",
                "besoin de savoir",
                "diffusion restreinte",
                "restreint",
                "restreinte",
                // ES/DE/IT/PT
                "beschränkt",
                "eingeschränkt",
                "limitato",
                "restringida",
                "restringido",
                "restrita",
                "restrito",
                "riservato",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Corporate Confidential",
        ContextEntry {
            keywords: &[
                "confidential",
                "company",
                "corporate",
                "business",
                "proprietary",
                // French / Français
                "confidentiel",
                "confidentielle",
                "exclusif",
                "propriétaire",
                // ES/DE/IT/PT
                "confidencial",
                "confidenziale",
                "eigentum",
                "propiedad exclusiva",
                "proprietario",
                "proprietário",
                "riservato",
                "vertraulich",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Highly Confidential",
        ContextEntry {
            keywords: &[
                "highly confidential",
                "sensitive",
                "restricted",
                "executive only",
                // French / Français
                "accès restreint",
                "restreint",
                "restreinte",
                // ES/DE/IT/PT
                "beschränkt",
                "eingeschränkt",
                "limitato",
                "restringida",
                "restringido",
                "restrita",
                "restrito",
                "riservato",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Do Not Distribute",
        ContextEntry {
            keywords: &[
                "distribute",
                "distribution",
                "circulation",
                "forward",
                "share",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Need to Know",
        ContextEntry {
            keywords: &[
                "need to know",
                "restricted access",
                "limited distribution",
                "authorized personnel",
                // French / Français
                "besoin de savoir",
                "diffusion restreinte",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Eyes Only",
        ContextEntry {
            keywords: &[
                "eyes only",
                "recipient only",
                "personal",
                "addressee only",
                // French / Français
                "pour vos yeux seulement",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Proprietary",
        ContextEntry {
            keywords: &[
                "proprietary",
                "trade secret",
                "intellectual property",
                "confidential business",
                // French / Français
                "exclusif",
                "propriétaire",
                "secret commercial",
                "secret d'affaires",
                // ES/DE/IT/PT
                "eigentum",
                "propiedad exclusiva",
                "proprietario",
                "proprietário",
                "vertraulich",
            ],
            distance: 80,
        },
    ),
    (
        "Corporate Classification",
        "Embargoed",
        ContextEntry {
            keywords: &[
                "embargo",
                "embargoed",
                "hold until",
                "not for release",
                "publication date",
                // French / Français
                "sous embargo",
                // ES/DE/IT/PT
                "sperrfrist",
            ],
            distance: 80,
        },
    ),
    // Financial Regulatory Labels
    (
        "Financial Regulatory Labels",
        "MNPI",
        ContextEntry {
            keywords: &[
                "mnpi",
                "material",
                "non-public",
                "insider",
                "trading",
                "securities",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Inside Information",
        ContextEntry {
            keywords: &[
                "inside information",
                "insider",
                "material",
                "non-public",
                "trading restriction",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Pre-Decisional",
        ContextEntry {
            keywords: &[
                "pre-decisional",
                "draft",
                "deliberative",
                "not final",
                "preliminary",
                // French / Français
                "brouillon",
                "provisoire",
                "ébauche",
                // ES/DE/IT/PT
                "borrador",
                "bozza",
                "entwurf",
                "rascunho",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Draft Not for Circulation",
        ContextEntry {
            keywords: &[
                "draft",
                "circulation",
                "preliminary",
                "not final",
                "review only",
                // French / Français
                "brouillon",
                "provisoire",
                "ébauche",
                // ES/DE/IT/PT
                "borrador",
                "bozza",
                "entwurf",
                "rascunho",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Market Sensitive",
        ContextEntry {
            keywords: &[
                "market sensitive",
                "price sensitive",
                "stock",
                "securities",
                "trading",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Information Barrier",
        ContextEntry {
            keywords: &[
                "information barrier",
                "chinese wall",
                "wall crossing",
                "restricted side",
                "public side",
            ],
            distance: 80,
        },
    ),
    (
        "Financial Regulatory Labels",
        "Investment Restricted",
        ContextEntry {
            keywords: &[
                "restricted list",
                "watch list",
                "grey list",
                "restricted securities",
                "trading restriction",
            ],
            distance: 80,
        },
    ),
    // Privacy Classification
    (
        "Privacy Classification",
        "PII Label",
        ContextEntry {
            keywords: &[
                "pii",
                "personally identifiable",
                "personal information",
                "sensitive data",
                // French / Français
                "données personnelles",
                "informations personnelles",
                "renseignements personnels",
                // ES/DE/IT/PT
                "dati personali identificabili",
                "información personal",
                "información personal identificable",
                "informazioni personali",
                "informação pessoal identificável",
                "informações pessoais",
                "personenbezogene daten",
                "persönliche informationen",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "PHI Label",
        ContextEntry {
            keywords: &[
                "phi",
                "protected health",
                "health information",
                "medical records",
                "patient data",
                // French / Français
                "informations de santé",
                "renseignements sur la santé",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "HIPAA",
        ContextEntry {
            keywords: &[
                "hipaa",
                "health insurance portability",
                "medical privacy",
                "health data",
                // French / Français
                "confidentialité médicale",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "GDPR Personal Data",
        ContextEntry {
            keywords: &[
                "gdpr",
                "personal data",
                "data subject",
                "data protection",
                "eu regulation",
                // French / Français
                "données personnelles",
                "données à caractère personnel",
                "protection des données",
                // ES/DE/IT/PT
                "dados pessoais",
                "datenschutz",
                "dati personali",
                "datos personales",
                "personenbezogene daten",
                "protección de datos",
                "protezione dei dati",
                "proteção de dados",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "PCI-DSS",
        ContextEntry {
            keywords: &[
                "pci",
                "pci-dss",
                "cardholder data",
                "payment card",
                "card data environment",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "FERPA",
        ContextEntry {
            keywords: &[
                "ferpa",
                "educational records",
                "student records",
                "student privacy",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "GLBA",
        ContextEntry {
            keywords: &[
                "glba",
                "gramm-leach-bliley",
                "financial privacy",
                "consumer financial",
                // French / Français
                "confidentialité financière",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "CCPA/CPRA",
        ContextEntry {
            keywords: &[
                "ccpa",
                "cpra",
                "california consumer",
                "california privacy",
                "consumer rights",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "SOX",
        ContextEntry {
            keywords: &[
                "sox",
                "sarbanes-oxley",
                "financial reporting",
                "internal controls",
                "audit",
            ],
            distance: 80,
        },
    ),
    (
        "Privacy Classification",
        "NPI",
        ContextEntry {
            keywords: &[
                "npi",
                "non-public personal",
                "financial privacy",
                "glba",
                "consumer information",
                // French / Français
                "confidentialité financière",
            ],
            distance: 80,
        },
    ),
    // Cloud Provider Secrets
    (
        "Cloud Provider Secrets",
        "AWS Access Key",
        ContextEntry {
            keywords: &["aws", "amazon", "access key", "aws key"],
            distance: 80,
        },
    ),
    (
        "Cloud Provider Secrets",
        "AWS Secret Key",
        ContextEntry {
            keywords: &[
                "aws",
                "aws secret",
                "aws_secret",
                "aws_secret_access_key",
                "aws_secret_key",
                "secret access key",
                "secret_access_key",
                "secretaccesskey",
                "secret key",
                "secretkey",
                "secret_key",
                "s3_secret_key",
                "s3_secret_access_key",
                "access key id",
                "access_key_id",
                "accesskeyid",
                "aws_access_key_id",
            ],
            distance: 80,
        },
    ),
    (
        "Cloud Provider Secrets",
        "Google API Key",
        ContextEntry {
            keywords: &["google", "gcp", "google api", "google cloud"],
            distance: 80,
        },
    ),
    // Code Platform Secrets
    (
        "Code Platform Secrets",
        "GitHub Token (Classic)",
        ContextEntry {
            keywords: &["github", "gh token", "personal access token"],
            distance: 80,
        },
    ),
    (
        "Code Platform Secrets",
        "GitHub Token (Fine-Grained)",
        ContextEntry {
            keywords: &["github", "fine-grained", "pat"],
            distance: 80,
        },
    ),
    (
        "Code Platform Secrets",
        "GitHub OAuth Token",
        ContextEntry {
            keywords: &["github oauth", "oauth token"],
            distance: 80,
        },
    ),
    (
        "Code Platform Secrets",
        "NPM Token",
        ContextEntry {
            keywords: &["npm", "node package", "npm token"],
            distance: 80,
        },
    ),
    (
        "Code Platform Secrets",
        "PyPI Token",
        ContextEntry {
            keywords: &["pypi", "python package", "pip"],
            distance: 80,
        },
    ),
    // Payment Service Secrets
    (
        "Payment Service Secrets",
        "Stripe Secret Key",
        ContextEntry {
            keywords: &["stripe", "payment", "stripe secret"],
            distance: 80,
        },
    ),
    (
        "Payment Service Secrets",
        "Stripe Publishable Key",
        ContextEntry {
            keywords: &["stripe", "publishable", "stripe key"],
            distance: 80,
        },
    ),
    // Messaging Service Secrets
    (
        "Messaging Service Secrets",
        "Slack Bot Token",
        ContextEntry {
            keywords: &["slack", "bot token", "slack bot"],
            distance: 80,
        },
    ),
    (
        "Messaging Service Secrets",
        "Slack User Token",
        ContextEntry {
            keywords: &["slack", "user token", "slack user"],
            distance: 80,
        },
    ),
    (
        "Messaging Service Secrets",
        "Slack Webhook",
        ContextEntry {
            keywords: &["slack", "webhook", "incoming webhook"],
            distance: 80,
        },
    ),
    (
        "Messaging Service Secrets",
        "SendGrid API Key",
        ContextEntry {
            keywords: &["sendgrid", "email api"],
            distance: 80,
        },
    ),
    (
        "Messaging Service Secrets",
        "Twilio API Key",
        ContextEntry {
            keywords: &["twilio", "sms", "messaging"],
            distance: 80,
        },
    ),
    (
        "Messaging Service Secrets",
        "Mailgun API Key",
        ContextEntry {
            keywords: &[
                "mailgun",
                "email",
                // French / Français
                "courriel",
                "courrier électronique",
                // ES/DE/IT/PT
                "correio eletronico",
                "correio eletrônico",
                "correo",
                "correo electrónico",
                "e-mail-adresse",
                "posta elettronica",
            ],
            distance: 80,
        },
    ),
    // North America - United States
    (
        "North America - United States",
        "USA SSN",
        ContextEntry {
            keywords: &[
                "social security number",
                "ssn",
                "social security no",
                // French / Français
                // ES/DE/IT/PT
                "numero de seguro social",
                "número de seguro social",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "USA ITIN",
        ContextEntry {
            keywords: &["individual taxpayer", "itin", "taxpayer identification"],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "USA EIN",
        ContextEntry {
            keywords: &["employer identification", "ein", "federal tax id", "fein"],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "USA Passport",
        ContextEntry {
            keywords: &[
                "us passport",
                "usa passport",
                "american passport",
                "passport number",
                "passport book",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "USA Passport Card",
        ContextEntry {
            keywords: &["passport card", "us passport card", "usa passport card"],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "USA Routing Number",
        ContextEntry {
            keywords: &[
                "routing number",
                "aba routing",
                "routing transit",
                // French / Français
                "numero de transit",
                "numéro de transit",
                // ES/DE/IT/PT
                "bankleitzahl",
                "blz",
                "codice di instradamento",
                "número de encaminhamento",
                "número de ruta",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US DEA Number",
        ContextEntry {
            keywords: &[
                "dea number",
                "dea registration",
                "dea no",
                "drug enforcement",
                // French / Français
                "contrôle des drogues",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US NPI",
        ContextEntry {
            keywords: &["npi", "national provider identifier", "provider number"],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US MBI",
        ContextEntry {
            keywords: &[
                "mbi",
                "medicare beneficiary",
                "beneficiary identifier",
                "medicare number",
                "medicare id",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US DoD ID",
        ContextEntry {
            keywords: &[
                "dod id",
                "military id",
                "edipi",
                "cac card",
                "common access card",
                "department of defense",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US Known Traveler Number",
        ContextEntry {
            keywords: &[
                "known traveler",
                "ktn",
                "global entry",
                "trusted traveler",
                "pass id",
                "nexus",
                "sentri",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "US Phone Number",
        ContextEntry {
            keywords: &[
                "phone",
                "telephone",
                "tel",
                "cell",
                "mobile",
                "call",
                "fax",
                // French / Français
                "cellulaire",
                "portable",
                "tél",
                "téléphone",
                // ES/DE/IT/PT
                "cellulare",
                "celular",
                "handy",
                "mobiltelefon",
                "móvil",
                "telefon",
                "telefone",
                "telefono",
                "telemóvel",
                "teléfono",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Alabama DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "alabama dl",
                "alabama license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "alabama driver license",
                "alabama driver's license",
                "alabama drivers license",
                "alabama driver licence",
                "alabama driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Alaska DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "alaska dl",
                "alaska license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "alaska driver license",
                "alaska driver's license",
                "alaska drivers license",
                "alaska driver licence",
                "alaska driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Arizona DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "arizona dl",
                "arizona license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "arizona driver license",
                "arizona driver's license",
                "arizona drivers license",
                "arizona driver licence",
                "arizona driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Arkansas DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "arkansas dl",
                "arkansas license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "arkansas driver license",
                "arkansas driver's license",
                "arkansas drivers license",
                "arkansas driver licence",
                "arkansas driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "California DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "california dl",
                "california license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "california driver license",
                "california driver's license",
                "california drivers license",
                "california driver licence",
                "california driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Colorado DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "colorado dl",
                "colorado license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "colorado driver license",
                "colorado driver's license",
                "colorado drivers license",
                "colorado driver licence",
                "colorado driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Connecticut DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "connecticut dl",
                "connecticut license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "connecticut driver license",
                "connecticut driver's license",
                "connecticut drivers license",
                "connecticut driver licence",
                "connecticut driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Delaware DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "delaware dl",
                "delaware license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "delaware driver license",
                "delaware driver's license",
                "delaware drivers license",
                "delaware driver licence",
                "delaware driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "DC DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "dc dl",
                "district of columbia license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "dc driver license",
                "dc driver's license",
                "district of columbia driver license",
                "district of columbia driver's license",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Florida DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "florida dl",
                "florida license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "florida driver license",
                "florida driver's license",
                "florida drivers license",
                "florida driver licence",
                "florida driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Georgia DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "georgia dl",
                "georgia license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "georgia driver license",
                "georgia driver's license",
                "georgia drivers license",
                "georgia driver licence",
                "georgia driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Hawaii DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "hawaii dl",
                "hawaii license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "hawaii driver license",
                "hawaii driver's license",
                "hawaii drivers license",
                "hawaii driver licence",
                "hawaii driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Idaho DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "idaho dl",
                "idaho license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "idaho driver license",
                "idaho driver's license",
                "idaho drivers license",
                "idaho driver licence",
                "idaho driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Illinois DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "illinois dl",
                "illinois license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "illinois driver license",
                "illinois driver's license",
                "illinois drivers license",
                "illinois driver licence",
                "illinois driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Indiana DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "indiana dl",
                "indiana license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "indiana driver license",
                "indiana driver's license",
                "indiana drivers license",
                "indiana driver licence",
                "indiana driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Iowa DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "iowa dl",
                "iowa license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "iowa driver license",
                "iowa driver's license",
                "iowa drivers license",
                "iowa driver licence",
                "iowa driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Kansas DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "kansas dl",
                "kansas license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "kansas driver license",
                "kansas driver's license",
                "kansas drivers license",
                "kansas driver licence",
                "kansas driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Kentucky DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "kentucky dl",
                "kentucky license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "kentucky driver license",
                "kentucky driver's license",
                "kentucky drivers license",
                "kentucky driver licence",
                "kentucky driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Louisiana DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "louisiana dl",
                "louisiana license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "louisiana driver license",
                "louisiana driver's license",
                "louisiana drivers license",
                "louisiana driver licence",
                "louisiana driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Maine DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "maine dl",
                "maine license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "maine driver license",
                "maine driver's license",
                "maine drivers license",
                "maine driver licence",
                "maine driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Maryland DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "maryland dl",
                "maryland license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "maryland driver license",
                "maryland driver's license",
                "maryland drivers license",
                "maryland driver licence",
                "maryland driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Massachusetts DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "massachusetts dl",
                "massachusetts license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "massachusetts driver license",
                "massachusetts driver's license",
                "massachusetts drivers license",
                "massachusetts driver licence",
                "massachusetts driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Michigan DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "michigan dl",
                "michigan license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "michigan driver license",
                "michigan driver's license",
                "michigan drivers license",
                "michigan driver licence",
                "michigan driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Minnesota DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "minnesota dl",
                "minnesota license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "minnesota driver license",
                "minnesota driver's license",
                "minnesota drivers license",
                "minnesota driver licence",
                "minnesota driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Mississippi DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "mississippi dl",
                "mississippi license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "mississippi driver license",
                "mississippi driver's license",
                "mississippi drivers license",
                "mississippi driver licence",
                "mississippi driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Missouri DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "missouri dl",
                "missouri license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "missouri driver license",
                "missouri driver's license",
                "missouri drivers license",
                "missouri driver licence",
                "missouri driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Montana DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "montana dl",
                "montana license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "montana driver license",
                "montana driver's license",
                "montana drivers license",
                "montana driver licence",
                "montana driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Nebraska DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "nebraska dl",
                "nebraska license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "nebraska driver license",
                "nebraska driver's license",
                "nebraska drivers license",
                "nebraska driver licence",
                "nebraska driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Nevada DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "nevada dl",
                "nevada license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "nevada driver license",
                "nevada driver's license",
                "nevada drivers license",
                "nevada driver licence",
                "nevada driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "New Hampshire DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "new hampshire dl",
                "new hampshire license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "new hampshire driver license",
                "new hampshire driver's license",
                "new hampshire drivers license",
                "new hampshire driver licence",
                "new hampshire driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "New Jersey DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "new jersey dl",
                "new jersey license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "new jersey driver license",
                "new jersey driver's license",
                "new jersey drivers license",
                "new jersey driver licence",
                "new jersey driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "New Mexico DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "new mexico dl",
                "new mexico license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "new mexico driver license",
                "new mexico driver's license",
                "new mexico drivers license",
                "new mexico driver licence",
                "new mexico driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "New York DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "new york dl",
                "new york license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "new york driver license",
                "new york driver's license",
                "new york drivers license",
                "new york driver licence",
                "new york driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "North Carolina DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "north carolina dl",
                "north carolina license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "north carolina driver license",
                "north carolina driver's license",
                "north carolina drivers license",
                "north carolina driver licence",
                "north carolina driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "North Dakota DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "north dakota dl",
                "north dakota license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "north dakota driver license",
                "north dakota driver's license",
                "north dakota drivers license",
                "north dakota driver licence",
                "north dakota driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Ohio DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "ohio dl",
                "ohio license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "ohio driver license",
                "ohio driver's license",
                "ohio drivers license",
                "ohio driver licence",
                "ohio driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Oklahoma DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "oklahoma dl",
                "oklahoma license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "oklahoma driver license",
                "oklahoma driver's license",
                "oklahoma drivers license",
                "oklahoma driver licence",
                "oklahoma driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Oregon DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "oregon dl",
                "oregon license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "oregon driver license",
                "oregon driver's license",
                "oregon drivers license",
                "oregon driver licence",
                "oregon driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Pennsylvania DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "pennsylvania dl",
                "pennsylvania license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "pennsylvania driver license",
                "pennsylvania driver's license",
                "pennsylvania drivers license",
                "pennsylvania driver licence",
                "pennsylvania driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Rhode Island DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "rhode island dl",
                "rhode island license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "rhode island driver license",
                "rhode island driver's license",
                "rhode island drivers license",
                "rhode island driver licence",
                "rhode island driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "South Carolina DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "south carolina dl",
                "south carolina license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "south carolina driver license",
                "south carolina driver's license",
                "south carolina drivers license",
                "south carolina driver licence",
                "south carolina driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "South Dakota DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "south dakota dl",
                "south dakota license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "south dakota driver license",
                "south dakota driver's license",
                "south dakota drivers license",
                "south dakota driver licence",
                "south dakota driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Tennessee DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "tennessee dl",
                "tennessee license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "tennessee driver license",
                "tennessee driver's license",
                "tennessee drivers license",
                "tennessee driver licence",
                "tennessee driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Texas DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "texas dl",
                "texas license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "texas driver license",
                "texas driver's license",
                "texas drivers license",
                "texas driver licence",
                "texas driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Utah DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "utah dl",
                "utah license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "utah driver license",
                "utah driver's license",
                "utah drivers license",
                "utah driver licence",
                "utah driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Vermont DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "vermont dl",
                "vermont license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "vermont driver license",
                "vermont driver's license",
                "vermont drivers license",
                "vermont driver licence",
                "vermont driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Virginia DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "virginia dl",
                "virginia license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "virginia driver license",
                "virginia driver's license",
                "virginia drivers license",
                "virginia driver licence",
                "virginia driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Washington DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "washington dl",
                "washington license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "washington driver license",
                "washington driver's license",
                "washington drivers license",
                "washington driver licence",
                "washington driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "West Virginia DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "west virginia dl",
                "west virginia license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "west virginia driver license",
                "west virginia driver's license",
                "west virginia drivers license",
                "west virginia driver licence",
                "west virginia driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Wisconsin DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "wisconsin dl",
                "wisconsin license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "wisconsin driver license",
                "wisconsin driver's license",
                "wisconsin drivers license",
                "wisconsin driver licence",
                "wisconsin driving licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - United States",
        "Wyoming DL",
        ContextEntry {
            keywords: &[
                "driver license",
                "drivers license",
                "driver's license",
                "dl",
                "wyoming dl",
                "wyoming license",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
                "wyoming driver license",
                "wyoming driver's license",
                "wyoming drivers license",
                "wyoming driver licence",
                "wyoming driving licence",
            ],
            distance: 50,
        },
    ),
    // North America - US Generic DL
    (
        "North America - US Generic DL",
        "Generic US DL",
        ContextEntry {
            keywords: &[
                "driver's license",
                "dl number",
                "driving license",
                "license id",
                "driver license",
                "drivers license",
                "licence number",
                "license number",
                "dl no",
                // French / Français
                "no de permis",
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de habilitação",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                "permiso de conducir",
            ],
            distance: 50,
        },
    ),
    // North America - Canada
    (
        "North America - Canada",
        "Canada SIN",
        ContextEntry {
            keywords: &[
                "social insurance number",
                "sin",
                "social insurance no",
                // French / Français
                "nas",
                "no d'assurance sociale",
                "numéro d'assurance sociale",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada BN",
        ContextEntry {
            keywords: &[
                "business number",
                "canada bn",
                "cra business",
                // French / Français
                "numéro d'entreprise",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada BN Root",
        ContextEntry {
            keywords: &[
                "business number",
                "business no",
                "canada bn",
                "cra business",
                "bn",
                // French / Français
                "numéro d'entreprise",
                "no d'entreprise",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada Passport",
        ContextEntry {
            keywords: &[
                "canadian passport",
                "canada passport",
                "passport canada",
                // French / Français
                "passeport canadien",
                "passeport du canada",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada Bank Code",
        ContextEntry {
            keywords: &["transit number", "institution number", "bank transit"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada PR Card",
        ContextEntry {
            keywords: &[
                "permanent resident",
                "pr card",
                "permanent resident card",
                "immigration",
                "landed immigrant",
                // French / Français
                "carte de résident permanent",
                "carte rp",
                "résident permanent",
                "résidente permanente",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Canada NEXUS",
        ContextEntry {
            keywords: &[
                "nexus",
                "nexus card",
                "pass id",
                "trusted traveler",
                "nexus number",
                "cbp pass",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Ontario DL",
        ContextEntry {
            keywords: &["ontario driver's licence", "ontario dl", "on dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Ontario HC",
        ContextEntry {
            keywords: &[
                "ohip",
                "ontario health card",
                "ontario health insurance",
                "health card number",
                "ohip number",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Quebec DL",
        ContextEntry {
            keywords: &[
                "quebec driver's licence",
                "quebec dl",
                "qc dl",
                "permis de conduire",
                "numéro de permis",
                "numéro de permis de conduire",
                "permis de conduire du québec",
                "saaq",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Quebec HC",
        ContextEntry {
            keywords: &[
                "ramq",
                "quebec hc",
                "carte soleil",
                "quebec health card",
                "health insurance quebec",
                // French — common RAMQ card references. "carte
                // d'assurance maladie" is the card's literal name
                // on RAMQ issues; "numéro d'assurance maladie" is
                // how French-Canadian forms ask for the number.
                "carte d'assurance maladie",
                "carte assurance maladie",
                "numéro d'assurance maladie",
                "regie assurance maladie",
                "régie de l'assurance maladie",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "British Columbia DL",
        ContextEntry {
            keywords: &[
                "british columbia driver's licence",
                "bc dl",
                "bc driver's licence",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "BC HC",
        ContextEntry {
            keywords: &[
                "bc msp",
                "medical services plan",
                "bc health card",
                "bc phn",
                "personal health number",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Alberta DL",
        ContextEntry {
            keywords: &["alberta driver's licence", "alberta dl", "ab dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Alberta HC",
        ContextEntry {
            keywords: &[
                "ahcip",
                "alberta health card",
                "alberta phn",
                "alberta health care insurance",
                "ab health",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Saskatchewan DL",
        ContextEntry {
            keywords: &["saskatchewan driver's licence", "saskatchewan dl", "sk dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Saskatchewan HC",
        ContextEntry {
            keywords: &[
                "saskatchewan health card",
                "sk health",
                "sk phn",
                "saskatchewan health number",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Manitoba DL",
        ContextEntry {
            keywords: &["manitoba driver's licence", "manitoba dl", "mb dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Manitoba HC",
        ContextEntry {
            keywords: &[
                "manitoba phin",
                "manitoba health card",
                "mb health",
                "personal health identification number",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "New Brunswick DL",
        ContextEntry {
            keywords: &[
                "new brunswick driver's licence",
                "new brunswick dl",
                "nb dl",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "New Brunswick HC",
        ContextEntry {
            keywords: &[
                "new brunswick health card",
                "nb medicare",
                "nb health",
                "new brunswick medicare",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Nova Scotia DL",
        ContextEntry {
            keywords: &["nova scotia driver's licence", "nova scotia dl", "ns dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Nova Scotia HC",
        ContextEntry {
            keywords: &[
                "nova scotia msi",
                "msi card",
                "msi number",
                "nova scotia health card",
                "ns health",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "PEI DL",
        ContextEntry {
            keywords: &["pei driver's licence", "prince edward island dl", "pe dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "PEI HC",
        ContextEntry {
            keywords: &[
                "pei health card",
                "prince edward island health",
                "pe health card",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Newfoundland DL",
        ContextEntry {
            keywords: &[
                "newfoundland driver's licence",
                "newfoundland dl",
                "nl dl",
                "labrador dl",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Newfoundland HC",
        ContextEntry {
            keywords: &[
                "newfoundland mcp",
                "mcp card",
                "mcp number",
                "medical care plan",
                "nl health card",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Yukon DL",
        ContextEntry {
            keywords: &["yukon driver's licence", "yukon dl", "yt dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "NWT DL",
        ContextEntry {
            keywords: &["northwest territories driver's licence", "nwt dl", "nt dl"],
            distance: 50,
        },
    ),
    (
        "North America - Canada",
        "Nunavut DL",
        ContextEntry {
            keywords: &["nunavut driver's licence", "nunavut dl", "nu dl"],
            distance: 50,
        },
    ),
    // North America - Mexico
    (
        "North America - Mexico",
        "Mexico CURP",
        ContextEntry {
            keywords: &[
                "curp",
                "clave unica",
                "clave unica de registro",
                "registro de poblacion",
                "population registry",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico RFC",
        ContextEntry {
            keywords: &[
                "rfc",
                "registro federal",
                "registro federal de contribuyentes",
                "federal taxpayer",
                "tax id mexico",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico Clave Elector",
        ContextEntry {
            keywords: &[
                "clave de elector",
                "credencial para votar",
                "credencial elector",
                "ine",
                "ife",
                "voter credential",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico INE CIC",
        ContextEntry {
            keywords: &[
                "cic",
                "codigo de identificacion",
                "ine cic",
                "credential identification code",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico INE OCR",
        ContextEntry {
            keywords: &[
                "ine ocr",
                "credencial ocr",
                "ocr ine",
                "clave ocr",
                "número ocr",
                "ocr:",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico Passport",
        ContextEntry {
            keywords: &[
                "pasaporte mexicano",
                "mexico passport",
                "mexican passport",
                "pasaporte",
            ],
            distance: 50,
        },
    ),
    (
        "North America - Mexico",
        "Mexico NSS",
        ContextEntry {
            keywords: &[
                "nss",
                "numero de seguro social",
                "imss",
                "seguro social",
                "instituto mexicano del seguro social",
            ],
            distance: 50,
        },
    ),
    // Europe - United Kingdom
    (
        "Europe - United Kingdom",
        "UK NIN",
        ContextEntry {
            keywords: &[
                "national insurance number",
                "nin",
                "national insurance no",
                "ni number",
                "nino",
                "ni no",
                "nat ins no",
                "rhif yswiriant gwladol",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "UK UTR",
        ContextEntry {
            keywords: &[
                "unique taxpayer reference",
                "utr",
                "tax reference",
                "self assessment",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "UK Passport",
        ContextEntry {
            keywords: &[
                "uk passport",
                "british passport",
                "united kingdom passport",
                "hmpo",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "UK Sort Code",
        ContextEntry {
            keywords: &[
                "sort code",
                "uk sort",
                "bank sort",
                "bank account",
                // French / Français
                "compte bancaire",
                "compte de banque",
                // ES/DE/IT/PT
                "bankkonto",
                "conta bancaria",
                "conta bancária",
                "conto bancario",
                "cuenta bancaria",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "British NHS",
        ContextEntry {
            keywords: &["nhs number", "nhs no", "national health service", "nhs"],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "UK Phone Number",
        ContextEntry {
            keywords: &[
                "phone",
                "telephone",
                "tel",
                "mobile",
                "uk phone",
                // French / Français
                "cellulaire",
                "portable",
                "tél",
                "téléphone",
                // ES/DE/IT/PT
                "cellulare",
                "celular",
                "handy",
                "mobiltelefon",
                "móvil",
                "telefon",
                "telefone",
                "telefono",
                "telemóvel",
                "teléfono",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - United Kingdom",
        "UK DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver licence",
                "dvla",
                "uk driving",
                "uk dl",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Europe - Germany
    (
        "Europe - Germany",
        "Germany ID",
        ContextEntry {
            keywords: &[
                "personalausweis",
                "german id",
                "identification number",
                "ausweisnummer",
                // Local script and spelling
                "ausweis-nr",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Germany",
        "Germany Passport",
        ContextEntry {
            keywords: &["german passport", "germany passport", "reisepass"],
            distance: 50,
        },
    ),
    (
        "Europe - Germany",
        "Germany Tax ID",
        ContextEntry {
            keywords: &[
                "steueridentifikationsnummer",
                // German writes this compound open as often as closed, and the
                // closed form above cannot match "Steuerliche
                // Identifikationsnummer". Added when Germany Tax ID moved from
                // always-run to context-gated and the labelled corpus turned up
                // exactly that spelling.
                "identifikationsnummer",
                "steuerliche",
                "steuer-id",
                "tax identification",
                "tin",
                "steuernummer",
                // French / Français
                "identification fiscale",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
                // Local script and spelling
                "steuer-identifikationsnummer",
                "idnr",
                "steuer-idnr",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Germany",
        "Germany Social Insurance",
        ContextEntry {
            keywords: &[
                "sozialversicherungsnummer",
                "social insurance",
                "sv-nummer",
                "rentenversicherung",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Germany",
        "Germany DL",
        ContextEntry {
            keywords: &[
                "fuhrerschein",
                "driving licence",
                "german driving",
                "fahrerlaubnis",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "führerschein",
                "führerscheinnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Germany",
        "Germany IBAN",
        ContextEntry {
            keywords: &["iban", "german bank", "bankverbindung", "kontonummer"],
            distance: 50,
        },
    ),
    // Europe - France
    (
        "Europe - France",
        "France NIR",
        ContextEntry {
            keywords: &[
                "insee",
                "nir",
                "securite sociale",
                "french social security",
                "numero de securite",
                // Local script and spelling
                "numéro de sécurité sociale",
                "n° de sécurité sociale",
                "no de sécurité sociale",
                "carte vitale",
                "numéro d'assurance maladie",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - France",
        "France Passport",
        ContextEntry {
            keywords: &["french passport", "france passport", "passeport"],
            distance: 50,
        },
    ),
    (
        "Europe - France",
        "France CNI",
        ContextEntry {
            keywords: &["carte nationale", "carte identite", "cni", "french id card"],
            distance: 50,
        },
    ),
    (
        "Europe - France",
        "France DL",
        ContextEntry {
            keywords: &[
                "permis de conduire",
                "french driving",
                "numéro de permis de conduire",
                "n° de permis",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - France",
        "France IBAN",
        ContextEntry {
            keywords: &["iban", "french bank", "compte bancaire", "rib"],
            distance: 50,
        },
    ),
    // Europe - Italy
    (
        "Europe - Italy",
        "Italy Codice Fiscale",
        ContextEntry {
            keywords: &["codice fiscale", "fiscal code", "italian tax", "cf"],
            distance: 50,
        },
    ),
    (
        "Europe - Italy",
        "Italy Passport",
        ContextEntry {
            keywords: &["italian passport", "italy passport", "passaporto"],
            distance: 50,
        },
    ),
    (
        "Europe - Italy",
        "Italy DL",
        ContextEntry {
            keywords: &[
                "patente di guida",
                "italian driving",
                "patente n",
                "n. patente",
                "numero patente",
                "numero della patente",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Italy",
        "Italy SSN",
        ContextEntry {
            keywords: &[
                "italian ssn",
                "tessera sanitaria",
                "health card",
                // French / Français
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Italy",
        "Italy Partita IVA",
        ContextEntry {
            keywords: &["partita iva", "vat number", "p.iva", "piva"],
            distance: 50,
        },
    ),
    // Europe - Netherlands
    (
        "Europe - Netherlands",
        "Netherlands BSN",
        ContextEntry {
            keywords: &[
                "burgerservicenummer",
                "bsn",
                "citizen service number",
                "sofinummer",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Netherlands",
        "Netherlands Passport",
        ContextEntry {
            keywords: &[
                "dutch passport",
                "netherlands passport",
                "nl passport",
                "paspoort",
                "paspoortnummer",
                "paspoortnr",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Netherlands",
        "Netherlands DL",
        ContextEntry {
            keywords: &["rijbewijs", "dutch driving", "netherlands driving licence"],
            distance: 50,
        },
    ),
    (
        "Europe - Netherlands",
        "Netherlands IBAN",
        ContextEntry {
            keywords: &["iban", "dutch bank", "nl bank", "rekeningnummer"],
            distance: 50,
        },
    ),
    // Europe - Spain
    (
        "Europe - Spain",
        "Spain DNI",
        ContextEntry {
            keywords: &[
                "dni",
                "documento nacional de identidad",
                "spanish id",
                "document nacional d'identitat",
                "nortasun agiria",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Spain",
        "Spain NIE",
        ContextEntry {
            keywords: &[
                "numero de identidad de extranjero",
                "foreigner id",
                "nie:",
                "nie no",
                "nie n.º",
                "número nie",
                "numero nie",
                "n.i.e.",
                "número de identidad de extranjero",
                "número de identificación de extranjero",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Spain",
        "Spain Passport",
        ContextEntry {
            keywords: &["spanish passport", "pasaporte", "spain passport"],
            distance: 50,
        },
    ),
    (
        "Europe - Spain",
        "Spain NSS",
        ContextEntry {
            keywords: &[
                "numero seguridad social",
                "nss",
                "spanish social security",
                // Local script and spelling
                "número de la seguridad social",
                "nuss",
                "número de afiliación",
                "afiliación a la seguridad social",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Spain",
        "Spain DL",
        ContextEntry {
            keywords: &[
                "permiso de conducir",
                "carnet de conducir",
                "spanish driving",
            ],
            distance: 50,
        },
    ),
    // Europe - Poland
    (
        "Europe - Poland",
        "Poland PESEL",
        ContextEntry {
            keywords: &[
                "pesel",
                "polish id",
                "personal identification number",
                "numer pesel",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Poland",
        "Poland NIP",
        ContextEntry {
            keywords: &[
                "nip",
                "numer identyfikacji podatkowej",
                "tax identification",
                // French / Français
                "identification fiscale",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Poland",
        "Poland REGON",
        ContextEntry {
            keywords: &["regon", "statistical number", "business registration"],
            distance: 50,
        },
    ),
    (
        "Europe - Poland",
        "Poland ID Card",
        ContextEntry {
            keywords: &[
                "dowod osobisty",
                "polish id card",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "dowód osobisty",
                "numer dowodu osobistego",
                "dowodu osobistego",
                "nr dowodu",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Poland",
        "Poland Passport",
        ContextEntry {
            keywords: &["polish passport", "paszport", "numer paszportu"],
            distance: 50,
        },
    ),
    (
        "Europe - Poland",
        "Poland DL",
        ContextEntry {
            keywords: &[
                "prawo jazdy",
                "polish driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "numer prawa jazdy",
                "prawa jazdy",
            ],
            distance: 50,
        },
    ),
    // Europe - Sweden
    (
        "Europe - Sweden",
        "Sweden PIN",
        ContextEntry {
            keywords: &[
                "personnummer",
                "swedish id",
                "personal identity number",
                "swedish personal number",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Sweden",
        "Sweden Passport",
        ContextEntry {
            keywords: &["swedish passport", "sverige pass"],
            distance: 50,
        },
    ),
    (
        "Europe - Sweden",
        "Sweden DL",
        ContextEntry {
            keywords: &[
                "korkort",
                "swedish driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "körkort",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Sweden",
        "Sweden Organisation Number",
        ContextEntry {
            keywords: &["organisationsnummer", "org number", "swedish company"],
            distance: 50,
        },
    ),
    // Europe - Portugal
    (
        "Europe - Portugal",
        "Portugal NIF",
        ContextEntry {
            keywords: &[
                "nif",
                "contribuinte",
                "tax identification",
                "numero fiscal",
                // French / Français
                "identification fiscale",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Portugal",
        "Portugal CC",
        ContextEntry {
            keywords: &[
                "cartao cidadao",
                "citizen card",
                "cartao de cidadao",
                "cc number",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Portugal",
        "Portugal Passport",
        ContextEntry {
            keywords: &["portuguese passport", "passaporte"],
            distance: 50,
        },
    ),
    (
        "Europe - Portugal",
        "Portugal NISS",
        ContextEntry {
            keywords: &[
                "niss",
                "seguranca social",
                "social security",
                "numero seguranca",
            ],
            distance: 50,
        },
    ),
    // Europe - Switzerland
    (
        "Europe - Switzerland",
        "Switzerland AHV",
        ContextEntry {
            keywords: &["ahv", "avs", "swiss social security", "ahv-nummer", "oasi"],
            distance: 50,
        },
    ),
    (
        "Europe - Switzerland",
        "Switzerland Passport",
        ContextEntry {
            keywords: &["swiss passport", "schweizer pass"],
            distance: 50,
        },
    ),
    (
        "Europe - Switzerland",
        "Switzerland DL",
        ContextEntry {
            keywords: &[
                "fuhrerschein",
                "swiss driving",
                "fahrausweis",
                "permis de conduire",
                "führerausweis",
                "fuehrerausweis",
                "licenza di condurre",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Switzerland",
        "Switzerland UID",
        ContextEntry {
            keywords: &[
                "uid",
                "unternehmens-identifikationsnummer",
                "swiss company",
                "che number",
            ],
            distance: 50,
        },
    ),
    // Europe - Turkey
    (
        "Europe - Turkey",
        "Turkey TC Kimlik",
        ContextEntry {
            keywords: &[
                "tc kimlik",
                "turkish id",
                "kimlik numarasi",
                "tc no",
                // Local script and spelling
                "t.c. kimlik no",
                "t.c. kimlik",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Turkey",
        "Turkey Passport",
        ContextEntry {
            keywords: &[
                "turkish passport",
                "turk pasaportu",
                "pasaport no",
                "pasaport numarası",
                "pasaport numarasi",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Turkey",
        "Turkey DL",
        ContextEntry {
            keywords: &[
                "surucu belgesi",
                "ehliyet",
                "turkish driving",
                "sürücü belgesi",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Turkey",
        "Turkey Tax ID",
        ContextEntry {
            keywords: &[
                "vergi kimlik",
                "vergi numarasi",
                "turkish tax",
                "vkn",
                "vergi no",
                "vergi numarası",
                "vergi kimlik numarası",
                "vergi kimlik no",
            ],
            distance: 50,
        },
    ),
    // Europe - Austria
    (
        "Europe - Austria",
        "Austria SVN",
        ContextEntry {
            keywords: &[
                "sozialversicherungsnummer",
                "svnr",
                "sv-nummer",
                "austrian social security",
                "versicherungsnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Austria",
        "Austria Passport",
        ContextEntry {
            keywords: &[
                "austrian passport",
                "osterreichischer reisepass",
                "reisepass",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Austria",
        "Austria ID Card",
        ContextEntry {
            keywords: &[
                "personalausweis",
                "austrian id",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "tarjeta de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Austria",
        "Austria DL",
        ContextEntry {
            keywords: &[
                "fuhrerschein",
                "austrian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Austria",
        "Austria Tax Number",
        ContextEntry {
            keywords: &[
                "steuernummer",
                "austrian tax",
                "tax number",
                "abgabenkontonummer",
                // French / Français
                "numéro d'impôt",
                "numéro fiscal",
            ],
            distance: 50,
        },
    ),
    // Europe - Belgium
    (
        "Europe - Belgium",
        "Belgium NRN",
        ContextEntry {
            keywords: &[
                "rijksregisternummer",
                "nrn",
                "national register number",
                "registre national",
                "insz",
                "rijksregisternr",
                "rijksregisternr.",
                "numéro national",
                "numéro de registre national",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Belgium",
        "Belgium Passport",
        ContextEntry {
            keywords: &["belgian passport", "belgisch paspoort", "passeport belge"],
            distance: 50,
        },
    ),
    (
        "Europe - Belgium",
        "Belgium DL",
        ContextEntry {
            keywords: &[
                "belgisch rijbewijs",
                "belgian driving",
                "permis de conduire belge",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Belgium",
        "Belgium VAT",
        ContextEntry {
            keywords: &[
                "btw",
                "tva",
                "belgian vat",
                "ondernemingsnummer",
                "numero entreprise",
                "numéro d'entreprise",
                "unternehmensnummer",
            ],
            distance: 50,
        },
    ),
    // Europe - Ireland
    (
        "Europe - Ireland",
        "Ireland PPS",
        ContextEntry {
            keywords: &["pps", "ppsn", "personal public service", "pps number"],
            distance: 50,
        },
    ),
    (
        "Europe - Ireland",
        "Ireland Passport",
        ContextEntry {
            keywords: &["irish passport", "ireland passport"],
            distance: 50,
        },
    ),
    (
        "Europe - Ireland",
        "Ireland DL",
        ContextEntry {
            keywords: &[
                "irish driving",
                "driving licence",
                "ceadunas tiomana",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Ireland",
        "Ireland Eircode",
        ContextEntry {
            keywords: &["eircode", "irish postcode", "postal code"],
            distance: 50,
        },
    ),
    // Europe - Denmark
    (
        "Europe - Denmark",
        "Denmark CPR",
        ContextEntry {
            keywords: &[
                "cpr",
                "personnummer",
                "cpr-nummer",
                "danish personal",
                "civil registration",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Denmark",
        "Denmark Passport",
        ContextEntry {
            keywords: &["danish passport", "dansk pas"],
            distance: 50,
        },
    ),
    (
        "Europe - Denmark",
        "Denmark DL",
        ContextEntry {
            keywords: &[
                "korekort",
                "danish driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "kørekort",
            ],
            distance: 50,
        },
    ),
    // Europe - Finland
    (
        "Europe - Finland",
        "Finland HETU",
        ContextEntry {
            keywords: &[
                "henkilotunnus",
                "hetu",
                "finnish personal identity",
                "personal identity code",
                // Local script and spelling
                "henkilötunnus",
                "personbeteckning",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Finland",
        "Finland Passport",
        ContextEntry {
            keywords: &[
                "finnish passport",
                "suomen passi",
                "passin numero",
                "passinumero",
                "passi nro",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Finland",
        "Finland DL",
        ContextEntry {
            keywords: &[
                "ajokortti",
                "finnish driving",
                "driving licence",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Europe - Norway
    (
        "Europe - Norway",
        "Norway FNR",
        ContextEntry {
            keywords: &[
                "fodselsnummer",
                "fnr",
                "norwegian personal",
                "birth number",
                "personnummer",
                // Local script and spelling
                "fødselsnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Norway",
        "Norway D-Number",
        ContextEntry {
            keywords: &["d-nummer", "d-number", "norwegian temporary"],
            distance: 50,
        },
    ),
    (
        "Europe - Norway",
        "Norway Passport",
        ContextEntry {
            keywords: &["norwegian passport", "norsk pass"],
            distance: 50,
        },
    ),
    (
        "Europe - Norway",
        "Norway DL",
        ContextEntry {
            keywords: &[
                "forerkort",
                "norwegian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "førerkort",
            ],
            distance: 50,
        },
    ),
    // Europe - Czech Republic
    (
        "Europe - Czech Republic",
        "Czech Birth Number",
        ContextEntry {
            keywords: &[
                "rodne cislo",
                "birth number",
                "czech personal",
                "rc",
                // Local script and spelling
                "rodné číslo",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Czech Republic",
        "Czech Passport",
        ContextEntry {
            keywords: &[
                "czech passport",
                "cesky pas",
                "číslo pasu",
                "cestovní pas",
                "cislo pasu",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Czech Republic",
        "Czech DL",
        ContextEntry {
            keywords: &[
                "ridicsky prukaz",
                "czech driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "řidičský průkaz",
                "číslo řidičského průkazu",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Czech Republic",
        "Czech ICO",
        ContextEntry {
            keywords: &[
                "identifikacni cislo",
                "business id",
                "ico",
                "ičo",
                "ič",
                "identifikační číslo",
                "identifikační číslo osoby",
            ],
            distance: 50,
        },
    ),
    // Europe - Hungary
    (
        "Europe - Hungary",
        "Hungary Personal ID",
        ContextEntry {
            keywords: &[
                "szemelyazonosito",
                "personal id",
                "hungarian id",
                "szemelyi szam",
                // Local script and spelling
                "személyi szám",
                "személyi azonosító",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Hungary",
        "Hungary TAJ",
        ContextEntry {
            keywords: &["taj szam", "social security", "taj", "egeszsegbiztositasi"],
            distance: 50,
        },
    ),
    (
        "Europe - Hungary",
        "Hungary Tax Number",
        ContextEntry {
            keywords: &[
                "adoazonosito",
                "tax number",
                "hungarian tax",
                "ado szam",
                // French / Français
                "numéro d'impôt",
                "numéro fiscal",
                // Local script and spelling
                "adóazonosító jel",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Hungary",
        "Hungary Passport",
        ContextEntry {
            keywords: &[
                "hungarian passport",
                "magyar utlevel",
                "útlevélszám",
                "útlevél",
                "utlevelszam",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Hungary",
        "Hungary DL",
        ContextEntry {
            keywords: &[
                "jogositvany",
                "hungarian driving",
                "vezetői engedély",
                "vezetoi engedely",
                "jogosítvány",
                "jogosítvány száma",
            ],
            distance: 50,
        },
    ),
    // Europe - Romania
    (
        "Europe - Romania",
        "Romania CNP",
        ContextEntry {
            keywords: &[
                "cnp",
                "cod numeric personal",
                "romanian personal",
                "personal numeric code",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Romania",
        "Romania CIF",
        ContextEntry {
            keywords: &[
                "cif",
                "cod identificare fiscala",
                "romanian tax",
                "fiscal code",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Romania",
        "Romania Passport",
        ContextEntry {
            keywords: &[
                "romanian passport",
                "pasaport",
                "pașaport",
                "număr pașaport",
                "numar pasaport",
                "pasaportul",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Romania",
        "Romania DL",
        ContextEntry {
            keywords: &[
                "permis de conducere",
                "romanian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Europe - Greece
    (
        "Europe - Greece",
        "Greece AFM",
        ContextEntry {
            keywords: &[
                "afm",
                "arithmos forologikou mitroou",
                "greek tax",
                "tax number",
                // French / Français
                "numéro d'impôt",
                "numéro fiscal",
                // Local script and spelling
                "αφμ",
                "α.φ.μ.",
                "αριθμός φορολογικού μητρώου",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Greece",
        "Greece AMKA",
        ContextEntry {
            keywords: &[
                "amka",
                "social security",
                "arithmos mitroou koinonikis asfalisis",
                // Local script and spelling
                "αμκα",
                "α.μ.κ.α.",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Greece",
        "Greece ID Card",
        ContextEntry {
            keywords: &[
                "taftotita",
                "greek id",
                "deltio taftotitas",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "δελτίο ταυτότητας",
                "αριθμός ταυτότητας",
                "α.δ.τ.",
                "αδτ",
                "αριθμός δελτίου ταυτότητας",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Greece",
        "Greece Passport",
        ContextEntry {
            keywords: &[
                "greek passport",
                "elliniko diavatirio",
                // Local script and spelling
                "διαβατήριο",
                "αριθμός διαβατηρίου",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Greece",
        "Greece DL",
        ContextEntry {
            keywords: &[
                "adeia odigisis",
                "greek driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "άδεια οδήγησης",
            ],
            distance: 50,
        },
    ),
    // Europe - Croatia
    (
        "Europe - Croatia",
        "Croatia OIB",
        ContextEntry {
            keywords: &[
                "oib",
                "osobni identifikacijski broj",
                "croatian personal",
                "personal identification number",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Croatia",
        "Croatia Passport",
        ContextEntry {
            keywords: &[
                "croatian passport",
                "hrvatska putovnica",
                "broj putovnice",
                "putovnica",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Croatia",
        "Croatia ID Card",
        ContextEntry {
            keywords: &[
                "osobna iskaznica",
                "croatian id",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                "broj osobne iskaznice",
                "osobne iskaznice",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Croatia",
        "Croatia DL",
        ContextEntry {
            keywords: &[
                "vozacka dozvola",
                "croatian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "vozačka dozvola",
                "broj vozačke dozvole",
            ],
            distance: 50,
        },
    ),
    // Europe - Bulgaria
    (
        "Europe - Bulgaria",
        "Bulgaria EGN",
        ContextEntry {
            keywords: &[
                "egn",
                "edinen grazhdanski nomer",
                "bulgarian personal",
                "unified civil number",
                // Local script and spelling
                "егн",
                "единен граждански номер",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Bulgaria",
        "Bulgaria LNC",
        ContextEntry {
            keywords: &[
                "lnch",
                "foreigner number",
                "personal number of foreigner",
                // Local script and spelling
                "лнч",
                "личен номер на чужденец",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Bulgaria",
        "Bulgaria ID Card",
        ContextEntry {
            keywords: &[
                "lichna karta",
                "bulgarian id",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "лична карта",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Bulgaria",
        "Bulgaria Passport",
        ContextEntry {
            keywords: &[
                "bulgarian passport",
                "bulgarski pasport",
                // Local script and spelling
                "паспорт",
            ],
            distance: 50,
        },
    ),
    // Europe - Slovakia
    (
        "Europe - Slovakia",
        "Slovakia Birth Number",
        ContextEntry {
            keywords: &[
                "rodne cislo",
                "birth number",
                "slovak personal",
                "rc",
                // Local script and spelling
                "rodné číslo",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Slovakia",
        "Slovakia Passport",
        ContextEntry {
            keywords: &[
                "slovak passport",
                "slovensky pas",
                "číslo pasu",
                "cestovný pas",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Slovakia",
        "Slovakia DL",
        ContextEntry {
            keywords: &[
                "vodicsky preukaz",
                "slovak driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "vodičský preukaz",
                "číslo vodičského preukazu",
            ],
            distance: 50,
        },
    ),
    // Europe - Lithuania
    (
        "Europe - Lithuania",
        "Lithuania Asmens Kodas",
        ContextEntry {
            keywords: &["asmens kodas", "lithuanian personal", "personal code", "ak"],
            distance: 50,
        },
    ),
    (
        "Europe - Lithuania",
        "Lithuania Passport",
        ContextEntry {
            keywords: &[
                "lithuanian passport",
                "lietuvos pasas",
                "paso numeris",
                "pasas nr",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Lithuania",
        "Lithuania DL",
        ContextEntry {
            keywords: &[
                "vairuotojo pazymejimas",
                "lithuanian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "vairuotojo pažymėjimas",
            ],
            distance: 50,
        },
    ),
    // Europe - Latvia
    (
        "Europe - Latvia",
        "Latvia Personas Kods",
        ContextEntry {
            keywords: &["personas kods", "latvian personal", "personal code", "p.k."],
            distance: 50,
        },
    ),
    (
        "Europe - Latvia",
        "Latvia Passport",
        ContextEntry {
            keywords: &[
                "latvian passport",
                "latvijas pase",
                "pases numurs",
                "pase nr",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Latvia",
        "Latvia DL",
        ContextEntry {
            keywords: &[
                "vaditaja aplieciba",
                "latvian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
                "vadītāja apliecība",
                "vaditaja apliecība",
                "vaditaja apliecibas",
            ],
            distance: 50,
        },
    ),
    // Europe - Estonia
    (
        "Europe - Estonia",
        "Estonia Isikukood",
        ContextEntry {
            keywords: &[
                "isikukood",
                "estonian personal",
                "personal identification code",
                "id-kood",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Estonia",
        "Estonia Passport",
        ContextEntry {
            keywords: &["estonian passport", "eesti pass"],
            distance: 50,
        },
    ),
    (
        "Europe - Estonia",
        "Estonia DL",
        ContextEntry {
            keywords: &[
                "juhiluba",
                "estonian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Europe - Slovenia
    (
        "Europe - Slovenia",
        "Slovenia EMSO",
        ContextEntry {
            keywords: &[
                "emso",
                "enotna maticna stevilka",
                "slovenian personal",
                "personal number",
                "emšo",
                "enotna matična številka občana",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Slovenia",
        "Slovenia Tax Number",
        ContextEntry {
            keywords: &[
                "davcna stevilka",
                "slovenian tax",
                "tax number",
                // French / Français
                "numéro d'impôt",
                "numéro fiscal",
                // Local script and spelling
                "davčna številka",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Slovenia",
        "Slovenia Passport",
        ContextEntry {
            keywords: &[
                "slovenian passport",
                "slovenski potni list",
                "potni list",
                "številka potnega lista",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Slovenia",
        "Slovenia DL",
        ContextEntry {
            keywords: &[
                "voznisko dovoljenje",
                "slovenian driving",
                "driving licence",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Europe - Luxembourg
    (
        "Europe - Luxembourg",
        "Luxembourg NIN",
        ContextEntry {
            keywords: &[
                "matricule",
                "luxembourg id",
                "national identification",
                "nin",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Luxembourg",
        "Luxembourg Passport",
        ContextEntry {
            keywords: &["luxembourg passport", "passeport"],
            distance: 50,
        },
    ),
    (
        "Europe - Luxembourg",
        "Luxembourg DL",
        ContextEntry {
            keywords: &[
                "permis de conduire",
                "luxembourg driving",
                "driving licence",
            ],
            distance: 50,
        },
    ),
    // Europe - Malta
    (
        "Europe - Malta",
        "Malta ID Card",
        ContextEntry {
            keywords: &[
                "maltese id",
                "identity card",
                "karta tal-identita",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Malta",
        "Malta Passport",
        ContextEntry {
            keywords: &["maltese passport", "passaport malti"],
            distance: 50,
        },
    ),
    (
        "Europe - Malta",
        "Malta TIN",
        ContextEntry {
            keywords: &[
                "maltese tax",
                "tin",
                "tax identification",
                // French / Français
                "identification fiscale",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
            ],
            distance: 50,
        },
    ),
    // Europe - Cyprus
    (
        "Europe - Cyprus",
        "Cyprus ID Card",
        ContextEntry {
            keywords: &[
                "cypriot id",
                "identity card",
                "taftotita",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "δελτίο ταυτότητας",
                "αριθμός ταυτότητας",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Cyprus",
        "Cyprus Passport",
        ContextEntry {
            keywords: &[
                "cypriot passport",
                "kypriako diavatirio",
                // Local script and spelling
                "διαβατήριο",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Cyprus",
        "Cyprus TIN",
        ContextEntry {
            keywords: &[
                "cypriot tax",
                "tin",
                "tax identification",
                // French / Français
                "identification fiscale",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
                // Local script and spelling
                "αφμ",
            ],
            distance: 50,
        },
    ),
    // Europe - Iceland
    (
        "Europe - Iceland",
        "Iceland Kennitala",
        ContextEntry {
            keywords: &["kennitala", "icelandic id", "personal id number", "kt"],
            distance: 50,
        },
    ),
    (
        "Europe - Iceland",
        "Iceland Passport",
        ContextEntry {
            keywords: &["icelandic passport", "islenskt vegabref"],
            distance: 50,
        },
    ),
    // Europe - Liechtenstein
    (
        "Europe - Liechtenstein",
        "Liechtenstein PIN",
        ContextEntry {
            keywords: &[
                "liechtenstein personal",
                "personal identification",
                "personenidentifikationsnummer",
                "peid",
            ],
            distance: 50,
        },
    ),
    (
        "Europe - Liechtenstein",
        "Liechtenstein Passport",
        ContextEntry {
            keywords: &["liechtenstein passport"],
            distance: 50,
        },
    ),
    // Europe - EU
    (
        "Europe - EU",
        "EU ETD",
        ContextEntry {
            keywords: &["eu emergency travel document", "etd", "emergency travel"],
            distance: 50,
        },
    ),
    (
        "Europe - EU",
        "EU VAT Generic",
        ContextEntry {
            keywords: &[
                "vat number",
                "vat registration",
                "eu vat",
                "value added tax",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - India
    (
        "Asia-Pacific - India",
        "India PAN",
        ContextEntry {
            keywords: &[
                "permanent account number",
                "pan",
                "pan card",
                "income tax",
                "pan no",
                // Local script and spelling
                "पैन कार्ड",
                "स्थायी खाता संख्या",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - India",
        "India Aadhaar",
        ContextEntry {
            keywords: &[
                "aadhaar",
                "aadhar",
                "aadhaar number",
                "uid number",
                "uidai",
                // Local script and spelling
                "आधार",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - India",
        "India Passport",
        ContextEntry {
            keywords: &[
                "indian passport",
                "india passport",
                "passport number",
                "passport no",
                "travel document",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "पासपोर्ट",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - India",
        "India DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver licence",
                "indian dl",
                "driving license india",
                "rto",
                // French / Français
                "permis de conduire",
                // Local script and spelling
                "ड्राइविंग लाइसेंस",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - India",
        "India Voter ID",
        ContextEntry {
            keywords: &[
                "voter id",
                "election commission",
                "voter card",
                "electoral",
                // Local script and spelling
                "मतदाता पहचान पत्र",
                "epic no",
                "epic number",
                "epic card",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - India",
        "India Ration Card",
        ContextEntry {
            keywords: &[
                "ration card",
                "ration number",
                "public distribution",
                "food supply",
                "bpl card",
                // Local script and spelling
                "राशन कार्ड",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - China
    (
        "Asia-Pacific - China",
        "China Resident ID",
        ContextEntry {
            keywords: &[
                "resident id",
                "identity card",
                "shenfenzheng",
                "id card number",
                "citizen id",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "身份证",
                "居民身份证",
                "身份证号码",
                "公民身份号码",
                "身份证号",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - China",
        "China Passport",
        ContextEntry {
            keywords: &[
                "chinese passport",
                "china passport",
                "passport number",
                "huzhao",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "护照",
                "护照号码",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - China",
        "Hong Kong ID",
        ContextEntry {
            keywords: &[
                "hong kong id",
                "hkid",
                "identity card",
                "hk id card",
                "hong kong identity",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "香港身份證",
                "身份證號碼",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - China",
        "Macau ID",
        ContextEntry {
            keywords: &[
                "macau id",
                "macau identity",
                "macau resident",
                "bilhete de identidade",
                // Local script and spelling
                "澳門身份證",
                "bir no",
                "bir n.º",
                "bilhete de identidade de residente",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - China",
        "Taiwan National ID",
        ContextEntry {
            keywords: &[
                "taiwan id",
                "national id",
                "identity number",
                "taiwan national",
                "roc id",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                "numéro d'identité",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                // Local script and spelling
                "身分證字號",
                "統一編號",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Japan
    (
        "Asia-Pacific - Japan",
        "Japan My Number",
        ContextEntry {
            keywords: &[
                "my number",
                "individual number",
                "kojin bango",
                "mynumber",
                "social security tax",
                // Local script and spelling
                "マイナンバー",
                "個人番号",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Japan",
        "Japan Passport",
        ContextEntry {
            keywords: &[
                "japanese passport",
                "japan passport",
                "passport number",
                "ryoken",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "旅券番号",
                "パスポート番号",
                "パスポート",
                "旅券",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Japan",
        "Japan DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver license",
                "unten menkyo",
                "japan licence",
                "japanese dl",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                // Local script and spelling
                "運転免許証",
                "免許証番号",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Japan",
        "Japan Juminhyo Code",
        ContextEntry {
            keywords: &[
                "juminhyo",
                "resident record",
                "resident registration",
                "juki net",
                "basic resident registry",
                // Local script and spelling
                "住民票コード",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Japan",
        "Japan Health Insurance",
        ContextEntry {
            keywords: &[
                "health insurance",
                "hoken",
                "insurer number",
                "hokensho",
                "medical insurance",
                // French / Français
                "assurance maladie",
                "assurance santé",
                // ES/DE/IT/PT
                "assicurazione sanitaria",
                "krankenversicherung",
                "seguro de salud",
                "seguro de saúde",
                "seguro médico",
                "seguro saude",
                // Local script and spelling
                "保険者番号",
                "健康保険証",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Japan",
        "Japan Residence Card",
        ContextEntry {
            keywords: &[
                "residence card",
                "zairyu card",
                "zairyu",
                "residence permit",
                "foreigner registration",
                // Local script and spelling
                "在留カード",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - South Korea
    (
        "Asia-Pacific - South Korea",
        "South Korea RRN",
        ContextEntry {
            keywords: &[
                "resident registration",
                "rrn",
                "jumin deungnok",
                "jumin",
                "resident number",
                // Local script and spelling
                "주민등록번호",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - South Korea",
        "South Korea Passport",
        ContextEntry {
            keywords: &[
                "korean passport",
                "korea passport",
                "passport number",
                "yeogwon",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "여권번호",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - South Korea",
        "South Korea DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver license",
                "korean dl",
                "unjon myonho",
                "korea licence",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                // Local script and spelling
                "운전면허",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Singapore
    (
        "Asia-Pacific - Singapore",
        "Singapore NRIC",
        ContextEntry {
            keywords: &[
                "nric",
                "national registration",
                "identity card",
                "singapore id",
                "ic number",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Singapore",
        "Singapore FIN",
        ContextEntry {
            keywords: &[
                "foreign identification",
                "foreign id",
                "work permit",
                "employment pass",
                // French / Français
                // ES/DE/IT/PT,
                "fin no",
                "fin number",
                "fin no.",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Singapore",
        "Singapore Passport",
        ContextEntry {
            keywords: &[
                "singapore passport",
                "passport number",
                "sg passport",
                "travel document",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Singapore",
        "Singapore DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver license",
                "singapore dl",
                "singapore licence",
                "traffic police",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Australia
    (
        "Asia-Pacific - Australia",
        "Australia TFN",
        ContextEntry {
            keywords: &[
                "tax file number",
                "tfn",
                "australian tax",
                "ato",
                "tax return",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia Medicare",
        ContextEntry {
            keywords: &[
                "medicare",
                "medicare number",
                "medicare card",
                "health insurance",
                "bulk billing",
                // French / Français
                "assurance maladie",
                "assurance santé",
                // ES/DE/IT/PT
                "assicurazione sanitaria",
                "krankenversicherung",
                "seguro de salud",
                "seguro de saúde",
                "seguro médico",
                "seguro saude",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia Passport",
        ContextEntry {
            keywords: &[
                "australian passport",
                "australia passport",
                "passport number",
                "travel document",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL NSW",
        ContextEntry {
            keywords: &[
                "nsw licence",
                "new south wales licence",
                "nsw driver",
                "rms",
                "service nsw",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL VIC",
        ContextEntry {
            keywords: &[
                "vic licence",
                "victoria licence",
                "vicroads",
                "victorian driver",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL QLD",
        ContextEntry {
            keywords: &[
                "qld licence",
                "queensland licence",
                "tmr",
                "queensland driver",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL WA",
        ContextEntry {
            keywords: &[
                "wa licence",
                "western australia licence",
                "wa driver",
                "dol wa",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL SA",
        ContextEntry {
            keywords: &["sa licence", "south australia licence", "sa driver", "dpti"],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL TAS",
        ContextEntry {
            keywords: &["tas licence", "tasmania licence", "tasmanian driver"],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL ACT",
        ContextEntry {
            keywords: &["act licence", "canberra licence", "act driver"],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Australia",
        "Australia DL NT",
        ContextEntry {
            keywords: &["nt licence", "northern territory licence", "nt driver"],
            distance: 50,
        },
    ),
    // Asia-Pacific - New Zealand
    (
        "Asia-Pacific - New Zealand",
        "New Zealand IRD",
        ContextEntry {
            keywords: &[
                "ird",
                "inland revenue",
                "tax number",
                "ird number",
                "nz tax",
                // French / Français
                "numéro d'impôt",
                "numéro fiscal",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - New Zealand",
        "New Zealand Passport",
        ContextEntry {
            keywords: &[
                "new zealand passport",
                "nz passport",
                "passport number",
                "aotearoa passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - New Zealand",
        "New Zealand NHI",
        ContextEntry {
            keywords: &[
                "nhi",
                "national health index",
                "health index",
                "nhi number",
                "health system",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - New Zealand",
        "New Zealand DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver licence",
                "nz licence",
                "nzta",
                "waka kotahi",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Philippines
    (
        "Asia-Pacific - Philippines",
        "Philippines PhilSys",
        ContextEntry {
            keywords: &[
                "philsys",
                "national id",
                "philid",
                "psn",
                "philippine identification",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Philippines",
        "Philippines TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification",
                "bureau of internal revenue",
                "taxpayer",
                // French / Français
                "contribuable",
                "identification fiscale",
                // ES/DE/IT/PT
                "contribuente",
                "contribuinte",
                "contribuyente",
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
                "steuerzahler",
                "bir tin",
                "bir no",
                "bir number",
                "bir form",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Philippines",
        "Philippines SSS",
        ContextEntry {
            keywords: &[
                "sss",
                "social security",
                "sss number",
                "social security system",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Philippines",
        "Philippines PhilHealth",
        ContextEntry {
            keywords: &[
                "philhealth",
                "health insurance",
                "philhealth number",
                "medical insurance",
                // French / Français
                "assurance maladie",
                "assurance santé",
                // ES/DE/IT/PT
                "assicurazione sanitaria",
                "krankenversicherung",
                "seguro de salud",
                "seguro de saúde",
                "seguro médico",
                "seguro saude",
                "philhealth pin",
                "philhealth id",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Philippines",
        "Philippines Passport",
        ContextEntry {
            keywords: &[
                "philippine passport",
                "philippines passport",
                "passport number",
                "dfa passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Philippines",
        "Philippines UMID",
        ContextEntry {
            keywords: &[
                "umid",
                "unified multi-purpose",
                "crn",
                "common reference number",
                "umid card",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Thailand
    (
        "Asia-Pacific - Thailand",
        "Thailand National ID",
        ContextEntry {
            keywords: &[
                "thai id",
                "national id",
                "bat prachakon",
                "citizen id",
                "identity card",
                // French / Français
                "carte d'identité",
                "carte nationale d'identité",
                "identité nationale",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "บัตรประชาชน",
                "เลขประจำตัวประชาชน",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Thailand",
        "Thailand Passport",
        ContextEntry {
            keywords: &[
                "thai passport",
                "thailand passport",
                "passport number",
                "nangsue doen thang",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "หนังสือเดินทาง",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Thailand",
        "Thailand DL",
        ContextEntry {
            keywords: &[
                "driving licence",
                "driver license",
                "thai dl",
                "bai kap khi",
                "land transport",
                // French / Français
                "permis de conduire",
                // ES/DE/IT/PT
                "carta de condução",
                "carteira de motorista",
                "fuhrerschein",
                "führerschein",
                "licencia de conducir",
                "patente di guida",
                // Local script and spelling
                "ใบขับขี่",
                "ใบอนุญาตขับรถ",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Thailand",
        "Thailand Tax ID",
        ContextEntry {
            keywords: &[
                "tax id",
                "tax number",
                "revenue department",
                "tin thailand",
                "vat number",
                // French / Français
                // ES/DE/IT/PT
                // Local script and spelling
                "เลขประจำตัวผู้เสียภาษี",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Malaysia
    (
        "Asia-Pacific - Malaysia",
        "Malaysia MyKad",
        ContextEntry {
            keywords: &[
                "mykad",
                "ic number",
                "identity card",
                "kad pengenalan",
                "nric malaysia",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                "no. k/p",
                "no. kp",
                "no k/p",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Malaysia",
        "Malaysia Passport",
        ContextEntry {
            keywords: &[
                "malaysian passport",
                "malaysia passport",
                "passport number",
                "pasport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Indonesia
    (
        "Asia-Pacific - Indonesia",
        "Indonesia NIK",
        ContextEntry {
            keywords: &[
                "nik",
                "nomor induk kependudukan",
                "ktp",
                "identity card",
                "kartu tanda penduduk",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Indonesia",
        "Indonesia NPWP",
        ContextEntry {
            keywords: &[
                "npwp",
                "nomor pokok wajib pajak",
                "tax id",
                "taxpayer number",
                "pajak",
                // French / Français
                // ES/DE/IT/PT
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Indonesia",
        "Indonesia Passport",
        ContextEntry {
            keywords: &[
                "indonesian passport",
                "indonesia passport",
                "passport number",
                "paspor",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Vietnam
    (
        "Asia-Pacific - Vietnam",
        "Vietnam CCCD",
        ContextEntry {
            keywords: &[
                "cccd",
                "cmnd",
                "citizen id",
                "can cuoc cong dan",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "căn cước công dân",
                "số định danh cá nhân",
                "số cccd",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Vietnam",
        "Vietnam Passport",
        ContextEntry {
            keywords: &[
                "vietnamese passport",
                "vietnam passport",
                "passport number",
                "ho chieu",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Vietnam",
        "Vietnam Tax Code",
        ContextEntry {
            keywords: &[
                "tax code",
                "ma so thue",
                "mst",
                "tax id",
                "tax number",
                // French / Français
                // ES/DE/IT/PT
                // Local script and spelling
                "mã số thuế",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Pakistan
    (
        "Asia-Pacific - Pakistan",
        "Pakistan CNIC",
        ContextEntry {
            keywords: &[
                "cnic",
                "computerized national identity",
                "nadra",
                "national identity card",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "شناختی کارڈ",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Pakistan",
        "Pakistan NICOP",
        ContextEntry {
            keywords: &[
                "nicop",
                "national identity card overseas",
                "overseas pakistani",
                "nadra nicop",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Pakistan",
        "Pakistan Passport",
        ContextEntry {
            keywords: &[
                "pakistani passport",
                "pakistan passport",
                "passport number",
                "travel document",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "پاسپورٹ",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Bangladesh
    (
        "Asia-Pacific - Bangladesh",
        "Bangladesh NID",
        ContextEntry {
            keywords: &[
                "nid",
                "national id",
                "voter id",
                "national identity",
                "smart card bangladesh",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                // Local script and spelling
                "জাতীয় পরিচয়পত্র",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Bangladesh",
        "Bangladesh Passport",
        ContextEntry {
            keywords: &[
                "bangladeshi passport",
                "bangladesh passport",
                "passport number",
                "e-passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "পাসপোর্ট",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Bangladesh",
        "Bangladesh TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification",
                "nbr",
                "national board of revenue",
                "taxpayer",
                // French / Français
                "contribuable",
                "identification fiscale",
                // ES/DE/IT/PT
                "contribuente",
                "contribuinte",
                "contribuyente",
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
                "steuerzahler",
            ],
            distance: 50,
        },
    ),
    // Asia-Pacific - Sri Lanka
    (
        "Asia-Pacific - Sri Lanka",
        "Sri Lanka NIC Old",
        ContextEntry {
            keywords: &[
                "nic",
                "national identity card",
                "identity card",
                "sri lanka id",
                "jatika handunumpat",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                "ජාතික හැඳුනුම්පත",
                "தேசிய அடையாள அட்டை",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Sri Lanka",
        "Sri Lanka NIC New",
        ContextEntry {
            keywords: &[
                "nic",
                "national identity card",
                "identity card",
                "sri lanka id",
                "new nic",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                "ජාතික හැඳුනුම්පත",
                "தேசிய அடையாள அட்டை",
            ],
            distance: 50,
        },
    ),
    (
        "Asia-Pacific - Sri Lanka",
        "Sri Lanka Passport",
        ContextEntry {
            keywords: &[
                "sri lankan passport",
                "sri lanka passport",
                "passport number",
                "travel document",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Brazil
    (
        "Latin America - Brazil",
        "Brazil CPF",
        ContextEntry {
            keywords: &[
                "cpf",
                "cadastro de pessoas fisicas",
                "cadastro pessoa fisica",
                "contribuinte",
                "receita federal",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Brazil",
        "Brazil CNPJ",
        ContextEntry {
            keywords: &[
                "cnpj",
                "cadastro nacional",
                "pessoa juridica",
                "razao social",
                "cnpj da empresa",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Brazil",
        "Brazil RG",
        ContextEntry {
            keywords: &[
                "rg",
                "registro geral",
                "carteira de identidade",
                "documento de identidade",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Brazil",
        "Brazil CNH",
        ContextEntry {
            keywords: &[
                "cnh",
                "carteira de habilitacao",
                "habilitacao",
                "driving licence",
                "carteira nacional",
                // French / Français
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Brazil",
        "Brazil SUS Card",
        ContextEntry {
            keywords: &[
                "cartao nacional de saude",
                "cns",
                "saude",
                "cartao sus",
                "cartão sus",
                "número sus",
                "cartão nacional de saúde",
                "sus:",
                "cns:",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Brazil",
        "Brazil Passport",
        ContextEntry {
            keywords: &[
                "passaporte",
                "brazilian passport",
                "brazil passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Argentina
    (
        "Latin America - Argentina",
        "Argentina DNI",
        ContextEntry {
            keywords: &[
                "dni",
                "documento nacional de identidad",
                "documento nacional",
                "renaper",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Argentina",
        "Argentina CUIL/CUIT",
        ContextEntry {
            keywords: &[
                "cuil",
                "cuit",
                "clave unica",
                "identificacion tributaria",
                "afip",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Argentina",
        "Argentina Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "argentinian passport",
                "argentina passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Colombia
    (
        "Latin America - Colombia",
        "Colombia Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de ciudadania",
                "documento identidad",
                "registraduria",
                "c.c.",
                "cc no",
                "cc n°",
                "cédula de ciudadanía",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Colombia",
        "Colombia NIT",
        ContextEntry {
            keywords: &[
                "nit",
                "numero de identificacion tributaria",
                "dian",
                "contribuyente",
                "tax id",
                // French / Français
                // ES/DE/IT/PT
                "identificación fiscal",
                "número fiscal",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Colombia",
        "Colombia NUIP",
        ContextEntry {
            keywords: &[
                "nuip",
                "numero unico de identificacion personal",
                "identificacion personal",
                "tarjeta identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Colombia",
        "Colombia Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "colombian passport",
                "colombia passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Chile
    (
        "Latin America - Chile",
        "Chile RUN/RUT",
        ContextEntry {
            keywords: &[
                "rut",
                "run",
                "rol unico tributario",
                "rol unico nacional",
                "cedula identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Chile",
        "Chile Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "chilean passport",
                "chile passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Peru
    (
        "Latin America - Peru",
        "Peru DNI",
        ContextEntry {
            keywords: &[
                "dni",
                "documento nacional de identidad",
                "reniec",
                "identidad",
                "documento identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Peru",
        "Peru RUC",
        ContextEntry {
            keywords: &[
                "ruc",
                "registro unico de contribuyentes",
                "sunat",
                "contribuyente",
                "tax id",
                // French / Français
                // ES/DE/IT/PT
                "identificación fiscal",
                "número fiscal",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Peru",
        "Peru Carnet Extranjeria",
        ContextEntry {
            keywords: &[
                "carnet de extranjeria",
                "carnet extranjeria",
                "ce",
                "migraciones",
                "extranjero",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Peru",
        "Peru Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "peruvian passport",
                "peru passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Venezuela
    (
        "Latin America - Venezuela",
        "Venezuela Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de identidad",
                "ci",
                "saime",
                "venezolano",
                "c.i.",
                "cédula de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Venezuela",
        "Venezuela RIF",
        ContextEntry {
            keywords: &[
                "rif",
                "registro de informacion fiscal",
                "seniat",
                "fiscal",
                "contribuyente",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Venezuela",
        "Venezuela Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "venezuelan passport",
                "venezuela passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Ecuador
    (
        "Latin America - Ecuador",
        "Ecuador Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de identidad",
                "cedula ciudadania",
                "registro civil",
                "identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Ecuador",
        "Ecuador RUC",
        ContextEntry {
            keywords: &[
                "ruc",
                "registro unico de contribuyentes",
                "sri",
                "contribuyente",
                "tax id",
                // French / Français
                // ES/DE/IT/PT
                "identificación fiscal",
                "número fiscal",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Ecuador",
        "Ecuador Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "ecuadorian passport",
                "ecuador passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Uruguay
    (
        "Latin America - Uruguay",
        "Uruguay Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de identidad",
                "documento identidad",
                "identidad",
                "dnic",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Uruguay",
        "Uruguay RUT",
        ContextEntry {
            keywords: &[
                "rut",
                "registro unico tributario",
                "dgi",
                "contribuyente",
                "tax id",
                // French / Français
                // ES/DE/IT/PT
                "identificación fiscal",
                "número fiscal",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Uruguay",
        "Uruguay Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "uruguayan passport",
                "uruguay passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Paraguay
    (
        "Latin America - Paraguay",
        "Paraguay Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de identidad",
                "identidad civil",
                "documento identidad",
                "policia nacional",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Paraguay",
        "Paraguay RUC",
        ContextEntry {
            keywords: &[
                "ruc",
                "registro unico de contribuyentes",
                "set",
                "dnit",
                "contribuyente",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Paraguay",
        "Paraguay Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "paraguayan passport",
                "paraguay passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Latin America - Costa Rica
    (
        "Latin America - Costa Rica",
        "Costa Rica Cedula",
        ContextEntry {
            keywords: &[
                "cedula",
                "cedula de identidad",
                "tse",
                "costarricense",
                "tribunal supremo",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Costa Rica",
        "Costa Rica DIMEX",
        ContextEntry {
            keywords: &[
                "dimex",
                "documento migratorio",
                "extranjero",
                "migracion",
                "residencia",
            ],
            distance: 50,
        },
    ),
    (
        "Latin America - Costa Rica",
        "Costa Rica Passport",
        ContextEntry {
            keywords: &[
                "pasaporte",
                "costa rican passport",
                "costa rica passport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Middle East - Saudi Arabia
    (
        "Middle East - Saudi Arabia",
        "Saudi Arabia National ID",
        ContextEntry {
            keywords: &[
                "national id",
                "iqama",
                "saudi id",
                "huwiyya",
                "ministry of interior",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                // Local script and spelling
                "رقم الهوية",
                "الهوية الوطنية",
                "رقم الإقامة",
                "رقم السجل المدني",
                "السجل المدني",
                "الاقامة",
                "رقم الاقامة",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Saudi Arabia",
        "Saudi Arabia Passport",
        ContextEntry {
            keywords: &[
                "saudi passport",
                "saudi arabia passport",
                "jawaz safar",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - UAE
    (
        "Middle East - UAE",
        "UAE Emirates ID",
        ContextEntry {
            keywords: &[
                "emirates id",
                "eid",
                "uae id",
                "identity card",
                "federal authority",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "الهوية الإماراتية",
                "رقم الهوية",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - UAE",
        "UAE Visa Number",
        ContextEntry {
            keywords: &[
                "visa number",
                "entry permit",
                "uae visa",
                "residence visa",
                "visa file",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - UAE",
        "UAE Passport",
        ContextEntry {
            keywords: &[
                "uae passport",
                "emirati passport",
                "passport number",
                "passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "pasaporte",
                "passaporte",
                "passaporto",
                "passnummer",
                "reisepass",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Israel
    (
        "Middle East - Israel",
        "Israel Teudat Zehut",
        ContextEntry {
            keywords: &[
                "teudat zehut",
                "mispar zehut",
                "identity number",
                "israeli id",
                "zehut",
                // French / Français
                "numéro d'identité",
                // Local script and spelling
                "תעודת זהות",
                "ת.ז.",
                "מספר זהות",
                "ת\"ז",
                "ת.ז",
                "מס' זהות",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Israel",
        "Israel Passport",
        ContextEntry {
            keywords: &[
                "israeli passport",
                "israel passport",
                "darkon",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "דרכון",
            ],
            distance: 50,
        },
    ),
    // Middle East - Qatar
    (
        "Middle East - Qatar",
        "Qatar QID",
        ContextEntry {
            keywords: &[
                "qid",
                "qatar id",
                "resident permit",
                "moi qatar",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "البطاقة الشخصية القطرية",
                "الرقم الشخصي",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Qatar",
        "Qatar Passport",
        ContextEntry {
            keywords: &[
                "qatar passport",
                "qatari passport",
                "passport number",
                "jawaz",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Kuwait
    (
        "Middle East - Kuwait",
        "Kuwait Civil ID",
        ContextEntry {
            keywords: &[
                "civil id",
                "paci",
                "kuwait id",
                "civil information",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "الرقم المدني",
                "البطاقة المدنية",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Kuwait",
        "Kuwait Passport",
        ContextEntry {
            keywords: &[
                "kuwaiti passport",
                "kuwait passport",
                "passport number",
                "passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "pasaporte",
                "passaporte",
                "passaporto",
                "passnummer",
                "reisepass",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Bahrain
    (
        "Middle East - Bahrain",
        "Bahrain CPR",
        ContextEntry {
            keywords: &[
                "cpr",
                "central population registration",
                "bahrain id",
                "personal number",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "الرقم الشخصي",
                "الرقم السكاني",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Bahrain",
        "Bahrain Passport",
        ContextEntry {
            keywords: &[
                "bahraini passport",
                "bahrain passport",
                "passport number",
                "passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "pasaporte",
                "passaporte",
                "passaporto",
                "passnummer",
                "reisepass",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Jordan
    (
        "Middle East - Jordan",
        "Jordan National ID",
        ContextEntry {
            keywords: &[
                "national number",
                "raqam watani",
                "jordanian id",
                "civil status",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "الرقم الوطني",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Jordan",
        "Jordan Passport",
        ContextEntry {
            keywords: &[
                "jordanian passport",
                "jordan passport",
                "passport number",
                "passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "pasaporte",
                "passaporte",
                "passaporto",
                "passnummer",
                "reisepass",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Lebanon
    (
        "Middle East - Lebanon",
        "Lebanon ID",
        ContextEntry {
            keywords: &[
                "lebanese id",
                "national id",
                "identity card",
                "hawiyya",
                "interior ministry",
                // French / Français
                "carte d'identité",
                "carte nationale d'identité",
                "identité nationale",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "رقم الهوية",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Lebanon",
        "Lebanon Passport",
        ContextEntry {
            keywords: &[
                "lebanese passport",
                "lebanon passport",
                "passport number",
                "general security",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Iraq
    (
        "Middle East - Iraq",
        "Iraq National ID",
        ContextEntry {
            keywords: &[
                "national card",
                "bitaqa wataniya",
                "iraqi id",
                "civil status",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "البطاقة الوطنية",
                "الرقم الوطني",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Iraq",
        "Iraq Passport",
        ContextEntry {
            keywords: &[
                "iraqi passport",
                "iraq passport",
                "passport number",
                "passport",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "pasaporte",
                "passaporte",
                "passaporto",
                "passnummer",
                "reisepass",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Middle East - Iran
    (
        "Middle East - Iran",
        "Iran Melli Code",
        ContextEntry {
            keywords: &[
                "melli code",
                "shomareh melli",
                "kart melli",
                "national code",
                "iranian id",
                // Local script and spelling
                "کد ملی",
                "شماره ملی",
            ],
            distance: 50,
        },
    ),
    (
        "Middle East - Iran",
        "Iran Passport",
        ContextEntry {
            keywords: &[
                "iranian passport",
                "iran passport",
                "passport number",
                "gozarnameh",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "گذرنامه",
            ],
            distance: 50,
        },
    ),
    // Africa - South Africa
    (
        "Africa - South Africa",
        "South Africa ID",
        ContextEntry {
            keywords: &[
                "south african id",
                "sa id",
                "identity number",
                "id number",
                "home affairs",
                // French / Français
                "numéro d'identité",
                "identiteitsnommer",
                "id-nommer",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - South Africa",
        "South Africa Passport",
        ContextEntry {
            keywords: &[
                "south african passport",
                "sa passport",
                "passport number",
                "home affairs",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - South Africa",
        "South Africa DL",
        ContextEntry {
            keywords: &[
                "driver's licence",
                "driving licence",
                "south african dl",
                "licence number",
                "traffic department",
                // French / Français
                "no de permis",
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    // Africa - Nigeria
    (
        "Africa - Nigeria",
        "Nigeria NIN",
        ContextEntry {
            keywords: &[
                "nin",
                "national identification number",
                "nimc",
                "national identity",
                "identity number",
                // French / Français
                "numéro d'identité",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Nigeria",
        "Nigeria BVN",
        ContextEntry {
            keywords: &[
                "bvn",
                "bank verification number",
                "bank verification",
                "nibss",
                "cbn",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Nigeria",
        "Nigeria TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification number",
                "firs",
                "tax id",
                "joint tax board",
                // French / Français
                // ES/DE/IT/PT
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Nigeria",
        "Nigeria Voter Card",
        ContextEntry {
            keywords: &[
                "voter card",
                "pvc",
                "voter identification",
                "inec",
                "permanent voter",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Nigeria",
        "Nigeria Driver Licence",
        ContextEntry {
            keywords: &[
                "driver's licence",
                "driving licence",
                "frsc",
                "licence number",
                "ndl",
                // French / Français
                "no de permis",
                "permis de conduire",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Nigeria",
        "Nigeria Passport",
        ContextEntry {
            keywords: &[
                "nigerian passport",
                "nigeria passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Africa - Kenya
    (
        "Africa - Kenya",
        "Kenya National ID",
        ContextEntry {
            keywords: &[
                "national id",
                "kenyan id",
                "identity card",
                "huduma namba",
                "maisha namba",
                // French / Français
                "carte d'identité",
                "carte nationale d'identité",
                "identité nationale",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                "tarjeta de identidad",
                "kitambulisho",
                "namba ya kitambulisho",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Kenya",
        "Kenya KRA PIN",
        ContextEntry {
            keywords: &["kra pin", "kra", "kenya revenue", "tax pin", "itax"],
            distance: 50,
        },
    ),
    (
        "Africa - Kenya",
        "Kenya NHIF",
        ContextEntry {
            keywords: &[
                "nhif",
                "national hospital insurance",
                "health insurance",
                "nhif number",
                // French / Français
                "assurance maladie",
                "assurance santé",
                // ES/DE/IT/PT
                "assicurazione sanitaria",
                "krankenversicherung",
                "seguro de salud",
                "seguro de saúde",
                "seguro médico",
                "seguro saude",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Kenya",
        "Kenya Passport",
        ContextEntry {
            keywords: &[
                "kenyan passport",
                "kenya passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Africa - Egypt
    (
        "Africa - Egypt",
        "Egypt National ID",
        ContextEntry {
            keywords: &[
                "national id",
                "raqam qawmi",
                "egyptian id",
                "identity card",
                "civil registry",
                // French / Français
                "carte d'identité",
                "carte nationale d'identité",
                "identité nationale",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "الرقم القومي",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Egypt",
        "Egypt Tax ID",
        ContextEntry {
            keywords: &[
                "tax id",
                "tax registration",
                "maslahat al-darayeb",
                "tax number",
                // French / Français
                // ES/DE/IT/PT
                // Local script and spelling
                "الرقم الضريبي",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Egypt",
        "Egypt Passport",
        ContextEntry {
            keywords: &[
                "egyptian passport",
                "egypt passport",
                "passport number",
                "jawaz safar",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Africa - Ghana
    (
        "Africa - Ghana",
        "Ghana Card",
        ContextEntry {
            keywords: &[
                "ghana card",
                "nia",
                "national identification",
                "identity card",
                "ghana id",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Ghana",
        "Ghana TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification",
                "gra",
                "taxpayer",
                "tax number",
                // French / Français
                "contribuable",
                "identification fiscale",
                "numéro d'impôt",
                "numéro fiscal",
                // ES/DE/IT/PT
                "contribuente",
                "contribuinte",
                "contribuyente",
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
                "steuerzahler",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Ghana",
        "Ghana NHIS",
        ContextEntry {
            keywords: &[
                "nhis",
                "national health insurance",
                "health insurance",
                "nhia",
                "health card",
                // French / Français
                // ES/DE/IT/PT
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Ghana",
        "Ghana Passport",
        ContextEntry {
            keywords: &[
                "ghanaian passport",
                "ghana passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Africa - Ethiopia
    (
        "Africa - Ethiopia",
        "Ethiopia National ID",
        ContextEntry {
            keywords: &[
                "fayda",
                "national id",
                "ethiopian id",
                "identity number",
                "fayda id",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                "numéro d'identité",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Ethiopia",
        "Ethiopia TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification",
                "erca",
                "ministry of revenue",
                "tax number",
                // French / Français
                "identification fiscale",
                "numéro d'impôt",
                "numéro fiscal",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Ethiopia",
        "Ethiopia Passport",
        ContextEntry {
            keywords: &[
                "ethiopian passport",
                "ethiopia passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Africa - Tanzania
    (
        "Africa - Tanzania",
        "Tanzania NIDA",
        ContextEntry {
            keywords: &[
                "nida",
                "national id",
                "tanzanian id",
                "nin",
                "national identification",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
                "kitambulisho",
                "namba ya kitambulisho",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Tanzania",
        "Tanzania TIN",
        ContextEntry {
            keywords: &[
                "tin",
                "tax identification",
                "tra",
                "tanzania revenue",
                "tax number",
                // French / Français
                "identification fiscale",
                "numéro d'impôt",
                "numéro fiscal",
                // ES/DE/IT/PT
                "identificación tributaria",
                "identificazione fiscale",
                "identificação fiscal",
                "steueridentifikation",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Tanzania",
        "Tanzania Passport",
        ContextEntry {
            keywords: &[
                "tanzanian passport",
                "tanzania passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
    // Africa - Morocco
    (
        "Africa - Morocco",
        "Morocco CIN",
        ContextEntry {
            keywords: &[
                "cin",
                "cnie",
                "carte nationale",
                "carte identite",
                "identite nationale",
                // Local script and spelling
                "البطاقة الوطنية للتعريف",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Morocco",
        "Morocco Tax ID",
        ContextEntry {
            keywords: &[
                "identifiant fiscal",
                "if",
                "dgi",
                "tax id",
                "impots",
                // French / Français
                "numéro fiscal",
                // ES/DE/IT/PT
                // Local script and spelling
                "التعريف الضريبي",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Morocco",
        "Morocco Passport",
        ContextEntry {
            keywords: &[
                "moroccan passport",
                "morocco passport",
                "passeport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Africa - Tunisia
    (
        "Africa - Tunisia",
        "Tunisia CIN",
        ContextEntry {
            keywords: &[
                "cin",
                "carte identite nationale",
                "carte identite",
                "tunisian id",
                "identity card",
                // French / Français
                "carte d'identité",
                "pièce d'identité",
                // ES/DE/IT/PT
                "bilhete de identidade",
                "carta d'identità",
                "carta di identità",
                "cartão de identidade",
                "cédula de identidad",
                "personalausweis",
                "tarjeta de identidad",
                // Local script and spelling
                "بطاقة التعريف الوطنية",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Tunisia",
        "Tunisia Passport",
        ContextEntry {
            keywords: &[
                "tunisian passport",
                "tunisia passport",
                "passeport",
                "passport number",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
                // Local script and spelling
                "جواز السفر",
                "جواز سفر",
            ],
            distance: 50,
        },
    ),
    // Africa - Uganda
    (
        "Africa - Uganda",
        "Uganda NIN",
        ContextEntry {
            keywords: &[
                "nin",
                "national identification number",
                "nira",
                "national id",
                "ugandan id",
                // French / Français
                "carte nationale d'identité",
                "identité nationale",
                // ES/DE/IT/PT
                "documento d'identità",
                "documento de identidade",
                "documento nacional",
                "identidade nacional",
                "identificación nacional",
                "personalausweis",
            ],
            distance: 50,
        },
    ),
    (
        "Africa - Uganda",
        "Uganda Passport",
        ContextEntry {
            keywords: &[
                "ugandan passport",
                "uganda passport",
                "passport number",
                "immigration",
                // French / Français
                "no de passeport",
                "numéro de passeport",
                // ES/DE/IT/PT
                "numero de pasaporte",
                "numero di passaporto",
                "numero do passaporte",
                "número de pasaporte",
                "número do passaporte",
                "passnummer",
                "reisepassnummer",
            ],
            distance: 50,
        },
    ),
];
