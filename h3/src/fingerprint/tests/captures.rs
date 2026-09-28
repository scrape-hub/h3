//! Byte sequences captured from Chrome 153 and Firefox 156 against
//! www.google.com. Only the first two requests of each connection are
//! kept: later ones carry the session's cookies.

/// Chrome control stream: type, SETTINGS, reserved frame, then PRIORITY_UPDATE for streams 0 and 4.
pub(crate) const CHROME_CONTROL: &[&str] = &[
        "00041f018001000006800400000740643301c000000a19787f87c00000005c793478c00000148657628900800f070007",
        "00753d342c2069800f07000704753d302c2069",
];

/// Chrome QPACK encoder stream up to the end of the instructions for stream 4.
pub(crate) const CHROME_ENCODER: &[&str] = &[
        "023fe1ff03c08bf1e3c2f31cf35055c87a7fc1b26068f5511894f40cbfe0d1eaa24114b4a6e571fc5b2530360f825062",
        "d498a83907416090bf04a0c5a93110f6d49b3d41217f6a4148b4a549275906497f83a8f5176a4148b4a549275a93c85f",
        "85a8eb10f6236a4148b4a549275a42a13f842d35a7d7ff20d5d07f66a281b0dae053fae46aa43f8429a77a8102e0fb53",
        "91aa71afb53cb8d7f6a435d74179163cc64b0db2eaecb8a7f59b1efd19fe94a0dd4aa62293a9ffb52f4f61e92b016d95",
        "c0b817029b8728ec330db2eaecb9df929bd9abfa5242cb40d25fa523b3e94f684c9fff099c90ab5fc1f5217efb4005df",
        "fa2d4b70ddf7da002ef7d16afbed00177766aec31ec327d785b606be9437674148b1275ad1ffb7fe711cf350552f4f61",
        "e92ff3f7de0fe42db3fcfd29fce93a62854bb60ea93f9fbef07f2f7f3f4a7f37a7b0f49ada7f9fbef07f216d9fe76b41",
        "48b1275ad1ad49e33505023f306d4148b1275ad1ad5d034ca7b29f88fe791aa90fe11fcfdde5497ca589d34d1f43aeba",
        "0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b03ee697e8d48e62b1e0b1d7f46a4",
        "731581d754df5f2c7cfdf6800bbdf43aeba0c41a4c7a9841a6a8b22c5f249c754c5fbef046cfdf6800bbbf6a4148b127",
        "5ad1ac3b093f052278383622734148b1275ad1ad5d034ca7b295bb96c418f57f87fe42fae05c1fcf6b4148b1275ad1ad",
        "49e42d1f0222226c4148b1275ad1ad199351508f04223634226b4148b1275ad1ade0fe1c6b023f30734148b1275ad1ad",
        "2db450b772d8831ea5a83213c9fe711cf350552f4f61e92ff3f7de0fe42db2b817780102edb3fcfd29fce93a62854bb6",
        "0ea93f9fbef07f2f2e05c0b83f9fa53f9bd3d87a4d6d3fcfdf783f90b6cae05de0040bb6cff3734148b1275abb0b296c",
        "42c43d07b1641272d25f839076756df2b4761fc20b62c49c75545a3f8442471d056bf2b4761fc20b62de8a3b3f831004",
        "e76ff2b4761fc20b62ddc741a41a4c7abf98d3dec6faffb361d1af48756ab77c3b31e8972ffbd8e0de836ef2b4761fc2",
        "0b62c43d7eac34d3a7a3bc7afd5869a74a82009c5311cf3505533e7bcba90d1429b4d34e9429b4a82d9dcb22ff9486a8",
        "7dcd30d25f6a4148b4a549275ad416cf023f31958690e4b692d49f9285b6007d286f",
];

/// Chrome HEADERS frame on stream 0.
pub(crate) const CHROME_HEADERS_0: &[&str] = &["010d0a00d188d78786858483828180"];

/// Chrome HEADERS frame on stream 4.
pub(crate) const CHROME_HEADERS_4: &[&str] =
    &["011f1d00d19bd7c1929190ff1f968f8e8d8c8b8a89888786858499838281959480"];

/// Server decoder stream received before Chrome encoded stream 4.
pub(crate) const CHROME_SERVER_DECODER_BEFORE_4: &[&str] = &["0380"];

/// Fields of Chrome's request on stream 0, in wire order.
pub(crate) const CHROME_FIELDS_0: &[(&str, &str)] = &[
    (":method", "GET"),
    (":authority", "www.google.com"),
    (":scheme", "https"),
    (":path", "/async/folae?async=_fmt:pb&udm=50&client_locale=de&client_country=de"),
    ("sec-fetch-site", "none"),
    ("sec-fetch-mode", "no-cors"),
    ("sec-fetch-dest", "empty"),
    ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"),
    ("priority", "u=4, i"),
];

/// Fields of Chrome's request on stream 4, in wire order.
pub(crate) const CHROME_FIELDS_4: &[(&str, &str)] = &[
    (":method", "GET"),
    (":authority", "www.google.com"),
    (":scheme", "https"),
    (":path", "/"),
    ("sec-ch-ua", "\"Google Chrome\";v=\"153\", \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"153\""),
    ("sec-ch-ua-mobile", "?0"),
    ("sec-ch-ua-platform", "\"Windows\""),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
    ("sec-ch-ua-arch", "\"x86\""),
    ("sec-ch-ua-platform-version", "\"19.0.0\""),
    ("sec-ch-ua-model", "\"\""),
    ("sec-ch-ua-bitness", "\"64\""),
    ("sec-ch-ua-wow64", "?0"),
    ("sec-ch-ua-full-version-list", "\"Google Chrome\";v=\"153.0.8010.53\", \"Not_A Brand\";v=\"8.0.0.0\", \"Chromium\";v=\"153.0.8010.53\""),
    ("sec-ch-prefers-color-scheme", "dark"),
    ("x-browser-channel", "stable"),
    ("x-browser-year", "2026"),
    ("x-browser-validation", "Nvr5k+iFMPN1OOuTAQHMfJ+Q6a8="),
    ("x-browser-copyright", "Copyright 2026 Google LLC. All Rights Reserved."),
    ("sec-fetch-site", "none"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-user", "?1"),
    ("sec-fetch-dest", "document"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"),
    ("priority", "u=0, i"),
];

/// Firefox control stream: type, SETTINGS, reserved frame.
pub(crate) const FIREFOX_CONTROL: &[&str] =
    &["00041501800100000714ab6037420080ffd2770133010801f8c739a37c74d91706c3e3a24c8540"];

/// Firefox QPACK encoder stream (type, capacity, inserts for stream 0).
pub(crate) const FIREFOX_ENCODER: &[&str] = &[
        "023fe1ff03661d095ad4164f8bf1e3c2f31cf35055c87a7f6a4148b4a549275a42a13f8690e4b692d49f6a4148b4a549",
        "275a93c85f86a87dcd30d25f6a4148b4a549275906497f83a8f5176a4148b4a549275ad416cf82ff0366aec31ec327d7",
        "85b6007d286f",
];

/// Firefox HEADERS frame on stream 0.
pub(crate) const FIREFOX_HEADERS_0: &[&str] = &[
        "0140c00785d1d7508bf1e3c2f31cf35055c87a7f518862c3c674a174f94f5f50bcd07f66a281b0dae053fae46aa43f84",
        "29a77a8102e0fb5391aa71afb53cb8d7da9677b816dc5c1fda988a4ea76040080010054c26b0b29fcb016dc5c15f0eb0",
        "497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177febe58f9fbed00177b",
        "5f399390bf45a96e1bbefb4005dffa2d5f7da002ef7f5f10929bd9abfa5242cb40d25fa523b3e94f684c9f10ff1f1112",
        "131415",
];

/// Firefox HEADERS frame on stream 4.
pub(crate) const FIREFOX_HEADERS_4: &[&str] = &[
        "0140f50700d1d7508bf1e3c2f31cf35055c87a7f51896251f7310f52e621ff5f50bcd07f66a281b0dae053fae46aa43f",
        "8429a77a8102e0fb5391aa71afb53cb8d7da9677b816dc5c1fda988a4ea76040080010054c26b0b29fcb016dc5c15f0e",
        "b5352398ac0fb9a5fa352398ac782c75fd1a91cc562baa6fa352398ac23bcdfefcd347d1a91cc563e7efb4005defaf96",
        "3e7efb4005db5f399390bf45a96e1bbefb4005dffa2d5f7da002ef7f5f10929bd9abfa5242cb40d25fa523b3e94f684c",
        "9f855d989d29ad171863c78f0bcc73cd415721e962c3c674a174f94f4484352398bf4385a8eb10f623428840e92ac7b0",
        "d31aaf4083b6073f",
];

/// Fields of Firefox's request on stream 0, in wire order.
pub(crate) const FIREFOX_FIELDS_0: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "www.google.com"),
    (":path", "/robots.txt"),
    (
        "user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) Gecko/20100101 Firefox/156.0",
    ),
    (
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    ("accept-language", "de,en-US;q=0.9,en;q=0.8"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("alt-used", "www.google.com"),
    ("upgrade-insecure-requests", "1"),
    ("sec-fetch-dest", "document"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-site", "none"),
    ("sec-fetch-user", "?1"),
    ("priority", "u=0, i"),
];

/// Fields of Firefox's request on stream 4, in wire order.
pub(crate) const FIREFOX_FIELDS_4: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "www.google.com"),
    (":path", "/favicon.ico"),
    (
        "user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) Gecko/20100101 Firefox/156.0",
    ),
    (
        "accept",
        "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
    ),
    ("accept-language", "de,en-US;q=0.9,en;q=0.8"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("alt-used", "www.google.com"),
    ("referer", "https://www.google.com/robots.txt"),
    ("sec-fetch-dest", "image"),
    ("sec-fetch-mode", "no-cors"),
    ("sec-fetch-site", "same-origin"),
    ("priority", "u=6"),
];
