local quic_v1 = string.char(0, 0, 0, 1)
local quic_v2_long_header = string.char(0xd0, 0x6b, 0x33, 0x43, 0xcf)

function quic_upgrade(ctx, desync)
    if not desync or not desync.dis or not desync.outgoing or not desync.dis.udp or not replay_first(desync) then
        return
    end

    local payload = desync.dis.payload
    if type(payload) ~= "string" or #payload < 7 or payload:sub(2, 5) ~= quic_v1 then
        return
    end

    local dcid_length = payload:byte(6)
    if not dcid_length or dcid_length < 8 or dcid_length > 20 or #payload < 7 + dcid_length then
        return
    end
    local scid_length = payload:byte(7 + dcid_length)
    if not scid_length or scid_length > 20 then
        return
    end

    local header_end = 7 + dcid_length + scid_length
    if #payload < header_end then
        return
    end

    local header = quic_v2_long_header .. payload:sub(6, header_end)
    local pad_len = 1200 - #header
    if pad_len <= 0 then
        rawsend_payload_segmented(desync, header)
        return
    end
    rawsend_payload_segmented(desync, header .. string.rep("\0", pad_len))
end
