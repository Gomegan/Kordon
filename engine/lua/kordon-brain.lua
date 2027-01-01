-- kordon-brain.lua
-- Kordon Stage 1 Lua extensions for zapret2 (winws2.exe):
--   1. kordon_rstdrop        - drops spoofed incoming TSPU TCP RST packets (TTL delta check)
--   2. kordon_circular       - per-host live strategy rotation across Top-3 winners (0 ms downtime)
--   3. kordon_probe_dispatch - source-port multiplexer for parallel zero-restart synthesis

local kordon_circ_hosts = {}
local kordon_circ_count = 0
local KORDON_CIRC_MAX_HOSTS = 2048
local KORDON_CIRC_EVICT_AGE = 1800

local function is_raw_ip(h)
	if type(h) ~= "string" or h == "" then
		return true
	end
	if h:match("^%d+%.%d+%.%d+%.%d+$") then
		return true
	end
	if h:find(":", 1, true) then
		return true
	end
	return false
end

local function host_matches_suffix(h, dom)
	if type(h) ~= "string" or type(dom) ~= "string" or dom == "" then
		return false
	end
	if h == dom then
		return true
	end
	local suf = "." .. dom
	return #h > #suf and h:sub(-#suf) == suf
end

local function kordon_circ_prune(now)
	if kordon_circ_count < KORDON_CIRC_MAX_HOSTS then
		return
	end
	for k, v in pairs(kordon_circ_hosts) do
		if not v or (now - (v.last_seen or 0)) > KORDON_CIRC_EVICT_AGE then
			kordon_circ_hosts[k] = nil
			kordon_circ_count = kordon_circ_count - 1
		end
	end
	if kordon_circ_count < KORDON_CIRC_MAX_HOSTS then
		return
	end
	-- Evict oldest last_seen entries down to 75% capacity (LRU instead of random pairs()).
	local entries = {}
	for k, v in pairs(kordon_circ_hosts) do
		entries[#entries + 1] = { key = k, ts = (v and v.last_seen) or 0 }
	end
	table.sort(entries, function(a, b) return a.ts < b.ts end)
	local keep = math.floor(KORDON_CIRC_MAX_HOSTS * 0.75)
	local to_remove = #entries - keep
	for i = 1, to_remove do
		local k = entries[i].key
		if kordon_circ_hosts[k] ~= nil then
			kordon_circ_hosts[k] = nil
			kordon_circ_count = kordon_circ_count - 1
		end
	end
end

local function kordon_circ_get_host(hkey, now)
	local rec = kordon_circ_hosts[hkey]
	if not rec then
		kordon_circ_prune(now)
		rec = { active = 1, fails = 0, fail_ts = 0, last_seen = now }
		kordon_circ_hosts[hkey] = rec
		kordon_circ_count = kordon_circ_count + 1
	else
		rec.last_seen = now
	end
	return rec
end

local function kordon_circ_record_fail(hrec, hkey, max_strat, fails_limit, window_sec, now)
	if not hrec then
		return
	end
	if now < hrec.fail_ts or (now - hrec.fail_ts) > window_sec then
		hrec.fails = 0
	end
	hrec.fail_ts = now
	hrec.fails = hrec.fails + 1
	if hrec.fails >= fails_limit and max_strat > 1 then
		hrec.active = (hrec.active % max_strat) + 1
		hrec.fails = 0
		DLOG("kordon_circular: rotated " .. tostring(hkey) .. " -> strategy #" .. tostring(hrec.active))
	end
end

-- Drops spoofed incoming TCP RST packets whose IP TTL / IPv6 HopLimit diverges from the
-- legitimate server SYN+ACK TTL recorded for this connection.
-- Zero extra WinDivert overhead: cuts off outgoing immediately and both directions after 64KB in / 32KB out.
function kordon_rstdrop(ctx, desync)
	if not desync or not desync.dis or not desync.dis.tcp or not desync.track then
		return VERDICT_PASS
	end
	if desync.outgoing then
		if ctx then
			instance_cutoff(ctx, true)
		end
		return VERDICT_PASS
	end

	local in_seq = pos_get(desync, "s", false) or 0
	local out_seq = pos_get(desync, "s", true) or 0
	local out_pkts = pos_get(desync, "n", true) or 0
	if in_seq > 65536 or out_seq > 32768 or out_pkts > 30 then
		if ctx then
			instance_cutoff(ctx)
		end
		return VERDICT_PASS
	end

	local lstate = desync.track.lua_state
	if not lstate then
		return VERDICT_PASS
	end
	local st = lstate.kordon_rst
	if not st then
		st = { synack_ttl = nil, dropped = 0, spoofed = false }
		lstate.kordon_rst = st
	end

	local ttl = (desync.dis.ip and desync.dis.ip.ip_ttl) or (desync.dis.ip6 and desync.dis.ip6.ip6_hlim)
	local flags = desync.dis.tcp.th_flags or 0

	if bitand(flags, TH_SYN + TH_ACK) == TH_SYN + TH_ACK then
		if ttl and st.synack_ttl == nil then
			st.synack_ttl = ttl
		end
		return VERDICT_PASS
	end

	if bitand(flags, TH_RST) ~= 0 then
		local max_drops = tonumber(desync.arg and desync.arg.max_drops) or 6
		local min_diff = tonumber(desync.arg and desync.arg.min_diff) or 3
		if type(st.synack_ttl) == "number" and type(ttl) == "number" and math.abs(ttl - st.synack_ttl) >= min_diff and st.dropped < max_drops then
			st.dropped = st.dropped + 1
			st.spoofed = true
			DLOG("kordon_rstdrop: dropped spoofed RST ttl=" .. tostring(ttl) .. " synack_ttl=" .. tostring(st.synack_ttl))
			return VERDICT_DROP
		end
	end
	return VERDICT_PASS
end

-- Per-host live orchestrator rotating through :kstrat=1..N strategy groups on early failures
-- (TCP retransmissions or incoming RSTs within maxseq) without restarting winws2.exe.
-- Fast-exits BEFORE orchestrate() on empty ACKs/incoming stream packets and cuts off established HTTPS flows
-- once past 32KB out / 64KB in so Twitch/YouTube/uploads incur zero ongoing Lua CPU overhead.
function kordon_circular(ctx, desync)
	if not desync then
		return VERDICT_PASS
	end

	local oarg = desync.arg or {}
	local max_seq = tonumber(oarg.maxseq) or 32768
	local max_in_seq = tonumber(oarg.maxinseq) or 65536

	if desync.dis and desync.dis.tcp then
		local tcp = desync.dis.tcp
		if desync.outgoing then
			local s_out = pos_get(desync, "s", false) or 0
			local n_out = pos_get(desync, "n", false) or 0
			if s_out > max_seq or n_out > 30 then
				if ctx and tcp.th_dport ~= 80 then
					instance_cutoff(ctx)
				end
				if ctx then
					execution_plan_cancel(ctx)
				end
				return VERDICT_PASS
			end
			local flags = tcp.th_flags or 0
			local is_syn = (bitand(flags, TH_SYN + TH_ACK) == TH_SYN)
			local plen = #(desync.reasm_data or desync.dis.payload or "")
			if plen == 0 and (not (is_syn and oarg.haspre == "1")) then
				if ctx then
					execution_plan_cancel(ctx)
				end
				return VERDICT_PASS
			end
		else
			local flags = tcp.th_flags or 0
			if bitand(flags, TH_RST) == 0 then
				local s_in = pos_get(desync, "s", false) or 0
				if s_in > max_in_seq and ctx and tcp.th_sport ~= 80 then
					instance_cutoff(ctx)
				end
				if ctx then
					execution_plan_cancel(ctx)
				end
				return VERDICT_PASS
			end
			-- Incoming TCP RST: count early handshake reset directly before orchestrate(),
			-- because strategy instances match tls_client_hello/http_req (plan is empty on RST).
			local tstate = desync.track and desync.track.lua_state
			local kcirc = tstate and tstate.kcirc
			if kcirc and kcirc.host_key and (not kcirc.fail_counted) and (kcirc.max_strat or 0) > 1 then
				local client_seq_pos = pos_get(desync, "s", true) or 0
				if client_seq_pos <= max_seq then
					kcirc.fail_counted = true
					local now = os.time()
					local fails_limit = tonumber(oarg.fails) or 2
					local window_sec = tonumber(oarg.window) or 45
					local hrec = kordon_circ_get_host(kcirc.host_key, now)
					kordon_circ_record_fail(hrec, kcirc.host_key, kcirc.max_strat, fails_limit, window_sec, now)
				end
			end
			if ctx then
				execution_plan_cancel(ctx)
			end
			return VERDICT_PASS
		end
	end

	orchestrate(ctx, desync)

	local class_key = oarg.key or "default"
	local fails_limit = tonumber(oarg.fails) or 2
	local retrans_limit = tonumber(oarg.retrans) or 2
	local window_sec = tonumber(oarg.window) or 45

	local plan = desync.plan
	if not plan or #plan == 0 then
		return VERDICT_PASS
	end

	local max_strat = 0
	for i = 1, #plan do
		local inst = plan[i]
		local ks = inst and inst.arg and tonumber(inst.arg.kstrat)
		if ks and ks > max_strat then
			max_strat = ks
		end
	end
	if max_strat < 1 then
		return replay_execution_plan(desync)
	end

	local tstate = desync.track and desync.track.lua_state
	local kcirc = nil
	if tstate then
		kcirc = tstate.kcirc
		if not kcirc then
			kcirc = { chosen = nil, host_key = nil, max_strat = 0, retrans = 0, fail_counted = false }
			tstate.kcirc = kcirc
		end
	end

	local now = os.time()
	if desync.dis and desync.dis.tcp then
		if desync.outgoing and #(desync.reasm_data or desync.dis.payload or "") > 0 then
			if kcirc then
				kcirc.max_strat = max_strat
				if kcirc.chosen == nil then
					local host = desync.track and desync.track.hostname
					if type(host) == "string" and host ~= "" and (not is_raw_ip(host)) then
						local hkey = class_key .. ":" .. tostring(host)
						local hrec = kordon_circ_get_host(hkey, now)
						if hrec.active > max_strat then
							hrec.active = 1
						end
						kcirc.host_key = hkey
						kcirc.chosen = hrec.active
					else
						kcirc.chosen = 1
					end
				end
				local seq_pos = pos_get(desync, "s", false) or 0
				if (not desync.replay) and seq_pos <= max_seq and is_retransmission(desync) then
					kcirc.retrans = kcirc.retrans + 1
					local spoofed = tstate.kordon_rst and tstate.kordon_rst.spoofed
					if kcirc.host_key and (not kcirc.fail_counted) and (kcirc.retrans >= retrans_limit or (spoofed and kcirc.retrans >= 1)) then
						kcirc.fail_counted = true
						local hrec = kordon_circ_get_host(kcirc.host_key, now)
						kordon_circ_record_fail(hrec, kcirc.host_key, max_strat, fails_limit, window_sec, now)
					end
				end
			end
		end
	end

	local is_syn_pre = false
	if desync.dis and desync.dis.tcp and desync.outgoing then
		local flags = desync.dis.tcp.th_flags or 0
		is_syn_pre = (bitand(flags, TH_SYN + TH_ACK) == TH_SYN) and (#(desync.reasm_data or desync.dis.payload or "") == 0)
	end

	local active_strat = (kcirc and kcirc.chosen) or 1
	if is_syn_pre and (not kcirc or kcirc.chosen == nil) then
		-- Read-only hostname lookup only: never pollute kordon_circ_hosts with raw IPs during SYN.
		local h = desync.track and desync.track.hostname
		if h and h ~= "" then
			local hrec = kordon_circ_hosts[class_key .. ":" .. tostring(h)]
			if hrec then
				active_strat = hrec.active
			end
		end
	end
	if active_strat > max_strat then
		active_strat = 1
	end

	local verdict = VERDICT_PASS
	for i = 1, #plan do
		local inst = plan[i]
		local ks = inst and inst.arg and tonumber(inst.arg.kstrat)
		local is_pre_inst = (inst and inst.arg and inst.arg.kpre == "1")
		if is_pre_inst == is_syn_pre and (ks == nil or ks == active_strat) then
			apply_execution_plan(desync, inst)
			if desync.arg then
				desync.arg.kstrat = nil
				desync.arg.kpre = nil
			end
			verdict = plan_instance_execute_preapplied(desync, verdict, inst)
		end
	end
	return verdict
end

-- Source-port multiplexer for parallel zero-restart synthesis probing.
-- Maps local port in [base, base + stride*(N+1)) to strategy slot = floor((port - base)/stride).
-- Slot 0 always passes through untouched (direct_none baseline).
-- Supports both phase-0 SYN strategies (:kpre=1, e.g. syndata) and ClientHello strategies.
function kordon_probe_dispatch(ctx, desync)
	if not desync or not desync.dis or not desync.dis.tcp then
		return VERDICT_PASS
	end
	local flags = desync.dis.tcp.th_flags or 0
	local is_syn = desync.outgoing and (bitand(flags, TH_SYN + TH_ACK) == TH_SYN)
	local plen = #(desync.reasm_data or desync.dis.payload or "")
	if (not desync.outgoing) or (plen == 0 and (not is_syn)) then
		if ctx then
			execution_plan_cancel(ctx)
		end
		return VERDICT_PASS
	end
	orchestrate(ctx, desync)

	local oarg = desync.arg or {}
	local base = tonumber(oarg.base) or 41000
	local stride = tonumber(oarg.stride) or 100
	if not stride or stride <= 0 then
		return VERDICT_PASS
	end

	local sport = desync.dis.tcp.th_sport
	if not sport or sport < base then
		return VERDICT_PASS
	end

	local slot = math.floor((sport - base) / stride)
	if slot == 0 then
		return VERDICT_PASS
	end

	local plan = desync.plan
	if not plan or #plan == 0 then
		return VERDICT_PASS
	end

	local h = string.lower(tostring((desync.track and desync.track.hostname) or ""))
	local is_yt = host_matches_suffix(h, "youtube.com")
		or host_matches_suffix(h, "googlevideo.com")
		or host_matches_suffix(h, "ytimg.com")
		or host_matches_suffix(h, "youtu.be")
	local is_syn_pre = (plen == 0 and is_syn)

	local verdict = VERDICT_PASS
	for i = 1, #plan do
		local inst = plan[i]
		local islot = inst and inst.arg and tonumber(inst.arg.slot)
		local yt_flag = inst and inst.arg and inst.arg.yt
		local is_pre_inst = (inst and inst.arg and inst.arg.kpre == "1")
		if islot == slot and is_pre_inst == is_syn_pre and (is_syn_pre or yt_flag == nil or (yt_flag == "1") == is_yt) then
			apply_execution_plan(desync, inst)
			if desync.arg then
				desync.arg.slot = nil
				desync.arg.yt = nil
				desync.arg.kpre = nil
			end
			verdict = plan_instance_execute_preapplied(desync, verdict, inst)
		end
	end
	return verdict
end
