package l3engine

// ServiceClass represents an independent traffic class that gets its own tailored L3/L4 strategy.
type ServiceClass string

const (
	ClassYouTube    ServiceClass = "youtube"
	ClassDiscord    ServiceClass = "discord"
	ClassCloudflare ServiceClass = "cloudflare"
	ClassGames      ServiceClass = "games"
	ClassGeneral    ServiceClass = "general"
)

// StrategySpec describes one zapret2 (winws2) desync technique family.
type StrategySpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	NeedsTS     bool     `json:"needs_ts"` // requires Windows TCP timestamps enabled
	PreArgs     []string `json:"pre_args,omitempty"` // optional phase-0 TCP SYN desync args (e.g. syndata)
	TLSArgs     []string `json:"tls_args"`
	HTTPArgs    []string `json:"http_args"`
	YTArgs      []string `json:"yt_args"`
}

// Catalog contains 15 orthogonal zapret2 desync families (plus direct_none) covering
// the full spectrum of RF TSPU behaviors including live ML-KEM browser cloning,
// phase-0 SYN payload injection (syndata), overlapping TCP segmentation (tcpseg),
// TCP MD5 RFC 2385 fooling, AutoTTL with IPv4/IPv6 fallbacks, fakeddisorder, and fake RST eviction.
var Catalog = []StrategySpec{
	{
		ID:          "fake_ts_sferum",
		Name:        "Fake TS + SeqOvl (Sferum/STUN)",
		Description: "Двойной фейк с tcp_ts=-600000 + multisplit seqovl (один из самых стабильных в РФ)",
		NeedsTS:     true,
		TLSArgs: []string{
			"--lua-desync=fake:blob=stun2:tcp_ts=-600000:ip6_hopbyhop:repeats=8",
			"--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:ip6_hopbyhop:repeats=8",
			"--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:ip6_hopbyhop:repeats=8",
			"--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=zero4:tcp_ts=-600000:ip6_hopbyhop:ip_id=zero:repeats=11",
			"--lua-desync=fake:blob=tls_sferum:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multisplit:pos=2,sld+2,midsld+2,endhost-3:seqovl=717:seqovl_pattern=tls_google2:ip_id=zero",
		},
	},
	{
		ID:          "fake_seqack_disorder",
		Name:        "Fake Seq/Ack + MultiDisorder",
		Description: "Фейки с битым tcp_seq=-10000/tcp_ack=-66000 + multidisorder (работает без TCP timestamps)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=11",
			"--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=11",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=11",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:ip_id=zero:repeats=11",
			"--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:ip_id=zero:repeats=7",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fake_ts_up",
		Name:        "Fake Seq+Ack+TS_UP + MultiSplit",
		Description: "Фейк с tcp_seq=1000 + tcp_ack=-66000 + tcp_ts_up (аналог ALT4, пробивает строгие ТСПУ)",
		NeedsTS:     true,
		TLSArgs: []string{
			"--lua-desync=fake:blob=stun:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:ip6_hopbyhop:repeats=6",
			"--lua-desync=fake:blob=tls_google:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:ip6_hopbyhop:repeats=6",
			"--lua-desync=multisplit",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:ip6_hopbyhop:repeats=6",
			"--lua-desync=multisplit",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=zero4:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:ip6_hopbyhop:ip_id=zero:repeats=11",
			"--lua-desync=fake:blob=tls_google3:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multisplit:pos=1,sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero",
		},
	},
	{
		ID:          "seqovl_clean",
		Name:        "Clean MultiSplit + SeqOvl",
		Description: "Чистый multisplit с seqovl без фейковых пакетов (минимальная задержка, максимум совместимости)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda",
		},
		HTTPArgs: []string{
			"--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda",
		},
		YTArgs: []string{
			"--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
		},
	},
	{
		ID:          "hostfakesplit_ts",
		Name:        "HostFakeSplit + TS",
		Description: "Разрезание SNI (midhost=midsld) с 4 подставными пакетами www.google.com и tcp_ts=-600000",
		NeedsTS:     true,
		TLSArgs: []string{
			"--lua-desync=hostfakesplit:host=www.google.com:midhost=midsld:tcp_ts=-600000:ip_id=zero:repeats=4",
		},
		HTTPArgs: []string{
			"--lua-desync=hostfakesplit:host=www.google.com:midhost=midsld:tcp_ts=-600000:ip_id=zero:repeats=4",
		},
		YTArgs: []string{
			"--lua-desync=hostfakesplit:host=www.google.com:midhost=midsld:tcp_ts=-600000:ip_id=zero:repeats=4",
		},
	},
	{
		ID:          "fake_sochi_disorder",
		Name:        "Fake SochiPark + STUN2 + MultiDisorder",
		Description: "Российский TLS-блоб sochi_park + stun2 с tcp_seq/tcp_ack + multidisorder (аналог ALT14)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=fake:blob=stun2:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=3",
			"--lua-desync=fake:blob=tls_sochi_park:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sochi_park:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:ip_id=zero:repeats=11",
			"--lua-desync=fake:blob=tls_sochi_park:tcp_seq=-10000:tcp_ack=-66000:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fake_badsum_disorder",
		Name:        "Fake BadSum + MultiDisorder",
		Description: "Фейки с битой контрольной суммой badsum (эффективно там, где ТСПУ не проверяет TCP checksum)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=fake:blob=tls_google:badsum:ip6_hopbyhop:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:badsum:ip6_hopbyhop:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=tls_google:badsum:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
	},
	{
		ID:          "fake_autottl_disorder",
		Name:        "AutoTTL (-2) + MultiDisorder",
		Description: "Физический TTL-fooling с резервом ip_ttl=6 и IPv6 HopLimit (фейк умирает между ТСПУ и сервером)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=fake:blob=stun2:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=4",
			"--lua-desync=fake:blob=tls_google:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=fake:blob=zero4:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=8",
			"--lua-desync=fake:blob=tls_google2:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fakedsplit_clean",
		Name:        "FakedSplit Interleaved (No SeqOvl)",
		Description: "Вплетение фейков между половинками SNI без seqovl (пробивает ресобирающие DPI и не ломает строгие CDN/Akamai)",
		NeedsTS:     true,
		TLSArgs: []string{
			"--lua-desync=fakedsplit:pos=1,sld+1,midsld+1:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=5",
		},
		HTTPArgs: []string{
			"--lua-desync=fakedsplit:pos=1,midsld:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=5",
		},
		YTArgs: []string{
			"--lua-desync=fakedsplit:pos=1,sld+1,midsld+1:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=6",
		},
	},
	{
		ID:          "fake_clone_autottl",
		Name:        "Live Browser Clone (ML-KEM) + AutoTTL",
		Description: "Клонирует реальный постквантовый ClientHello браузера с белым SNI gosuslugi.ru и физическим AutoTTL",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_sferum:sni_del:sni_first=gosuslugi.ru",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_google2:sni_del:sni_first=www.google.com",
			"--lua-desync=fake:blob=zero4:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=8",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:ip_autottl=-2,3-20:ip_ttl=6:ip6_autottl=-2,3-20:ip6_ttl=6:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fake_clone_md5",
		Name:        "Live Browser Clone + TCP MD5",
		Description: "Клон реального ClientHello с sberbank.ru и опцией RFC 2385 TCP MD5 (работает без TCP timestamps и badsum)",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_sferum:sni_del:sni_first=sberbank.ru",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=fake:blob=tls_sferum:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_google2:sni_del:sni_first=www.google.com",
			"--lua-desync=fake:blob=zero4:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=8",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fakeddisorder_ts",
		Name:        "FakedDisorder Interleaved + TS",
		Description: "Вплетение фейков с обратным порядком сегментов (мощнее fakedsplit против ресобирающих ТСПУ)",
		NeedsTS:     true,
		TLSArgs: []string{
			"--lua-desync=fakeddisorder:pos=1,sld+1,midsld+1:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=5",
		},
		HTTPArgs: []string{
			"--lua-desync=fakeddisorder:pos=1,midsld:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=5",
		},
		YTArgs: []string{
			"--lua-desync=fakeddisorder:pos=1,sld+1,midsld+1:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=6",
		},
	},
	{
		ID:          "fake_rst_disorder",
		Name:        "Fake RST Eviction + MultiDisorder",
		Description: "Фейковый RST с TCP MD5 очищает таблицу conntrack ТСПУ перед ClientHello + multidisorder",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=rst:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=fake:blob=tls_sferum:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=5",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=rst:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=rst:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=fake:blob=tls_google2:tls_mod=rnd,dupsid,sni=www.google.com:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=6",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fake_syndata_disorder",
		Name:        "SYNData Phase-0 + MultiDisorder",
		Description: "Подмешивание фейкового TLS прямо в TCP SYN (фаза 0) + multidisorder — пробивает stateful-ТСПУ, игнорирующие фейки после рукопожатия",
		NeedsTS:     false,
		PreArgs: []string{
			"--lua-desync=syndata:blob=tls_sferum:ip_id=zero",
		},
		TLSArgs: []string{
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "fake_tcpseg_md5",
		Name:        "TCPSeg Overlap + Live Clone (MD5)",
		Description: "Перекрывающийся TCP-сегмент через SNI (tcpseg + seqovl + TCP MD5) с клоном ClientHello и multidisorder",
		NeedsTS:     false,
		TLSArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_sferum:sni_del:sni_first=gosuslugi.ru",
			"--lua-desync=tcpseg:pos=0,midsld:seqovl=568:seqovl_pattern=tls_4pda:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=4",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		HTTPArgs: []string{
			"--lua-desync=tcpseg:pos=0,midsld:seqovl=568:seqovl_pattern=tls_4pda:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
		},
		YTArgs: []string{
			"--lua-desync=tls_client_hello_clone:blob=kclone:fallback=tls_google2:sni_del:sni_first=www.google.com",
			"--lua-desync=tcpseg:pos=0,midsld:seqovl=681:seqovl_pattern=tls_google:tcp_md5:ip6_hopbyhop:ip_id=zero",
			"--lua-desync=fake:blob=kclone:tls_mod=rnd,dupsid:tcp_md5:ip6_hopbyhop:ip_id=zero:repeats=4",
			"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
		},
	},
	{
		ID:          "direct_none",
		Name:        "Напрямую (Без обхода)",
		Description: "Не модифицировать пакеты — идеально для Epic Games/CDN, когда сервис доступен напрямую без блокировок",
		NeedsTS:     false,
	},
}

// FindStrategy looks up a StrategySpec by ID, falling back to the first catalog entry.
func FindStrategy(id string) StrategySpec {
	for _, s := range Catalog {
		if s.ID == id {
			return s
		}
	}
	return Catalog[0]
}
