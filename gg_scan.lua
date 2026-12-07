-- ============================================================
-- 王者荣耀偏移扫描器（GG 修改器 Lua 脚本）
-- 用于找：
--   1. 矩阵链起点   cppBss + off
--   2. 英雄链起点   coreBss + off
--
-- 用法：
--   1. GG 挂到 com.tencent.tmgp.sgame
--   2. 把本脚本放进 GG 的脚本目录
--   3. 执行脚本
-- ============================================================

-- ---------------- 工具函数 ----------------
local function log(s)
    gg.toast(s)
    gg.alert(s, "继续")
    print(s)
end

-- 读一个 uint64 指针
local function read_ptr(addr)
    if addr == nil or addr < 0x1000 then return 0 end
    local r = gg.getValues({{address = addr, flags = gg.TYPE_QWORD}})
    if r == nil or r[1] == nil then return 0 end
    local v = r[1].value
    if v == nil then return 0 end
    -- GG 的 QWORD 可能返回负数（补码），转成无符号
    if v < 0 then
        v = v + 18446744073709551616.0
    end
    return math.floor(v)
end

-- 读 int32
local function read_int(addr)
    local r = gg.getValues({{address = addr, flags = gg.TYPE_DWORD}})
    if r == nil or r[1] == nil then return 0 end
    return math.floor(r[1].value or 0)
end

-- 读 float
local function read_float(addr)
    local r = gg.getValues({{address = addr, flags = gg.TYPE_FLOAT}})
    if r == nil or r[1] == nil then return 0 end
    return r[1].value or 0
end

-- 判断是不是合理指针
local function plausible(p)
    return p >= 0x1000000000 and p <= 0x7FFFFFFFFFFF
end

-- 批量读 8 字节（一次读很多地址，快）
local function read_ptr_batch(addrs)
    if #addrs == 0 then return {} end
    local list = {}
    for i, a in ipairs(addrs) do
        list[i] = {address = a, flags = gg.TYPE_QWORD}
    end
    local res = gg.getValues(list)
    local out = {}
    for i in ipairs(addrs) do
        local v = 0
        if res[i] then
            v = res[i].value or 0
            if v < 0 then v = v + 18446744073709551616.0 end
            v = math.floor(v)
        end
        out[i] = v
    end
    return out
end

-- ---------------- 找段 ----------------
-- 从 getRangesList 里挑出指定名字的 rw- 段
local function find_rw_ranges(name)
    local all = gg.getRangesList()
    local out = {}
    if all == nil then return out end

    for _, r in ipairs(all) do
        local n = r.name or r.path or ""
        if n:find(name, 1, true) then
            local st = r.start
            local en = r["end"]
            local state = r.state or ""
            -- rw- 段
            if state:find("w") then
                out[#out + 1] = {start = st, stop = en, name = n, state = state}
            end
        end
    end
    return out
end

-- ---------------- 验证矩阵 ----------------
local function probe_matrix(m1)
    if not plausible(m1) then return false end

    local m2 = read_ptr(m1 + 0xB8)
    if not plausible(m2) then return false end

    local m3 = read_ptr(m2 + 0x0)
    if not plausible(m3) then return false end

    local m4 = read_ptr(m3 + 0x8)
    if not plausible(m4) then return false end

    local mat = m4 + 0x128

    -- 读 16 个 float
    local list = {}
    for i = 0, 15 do
        list[i + 1] = {address = mat + i * 4, flags = gg.TYPE_FLOAT}
    end
    local res = gg.getValues(list)
    if res == nil then return false end

    local f = {}
    for i = 1, 16 do
        f[i] = res[i] and res[i].value or 0
    end

    local function inrange(v, lo, hi)
        local a = math.abs(v)
        return a >= lo and a <= hi
    end

    -- 视图矩阵特征
    if not inrange(f[1], 1e-5, 1e4) then return false end
    if not inrange(f[6], 1e-5, 1e4) then return false end
    if not inrange(f[16], 1e-5, 1e6) then return false end

    return true, mat
end

-- ---------------- 验证英雄链 ----------------
local function probe_self(selfL1)
    if not plausible(selfL1) then return 0 end

    local heroArr = selfL1 + 0x118
    local valid = 0

    for i = 0, 9 do
        local slot = read_ptr(heroArr + i * 0x18)
        if plausible(slot) then
            local hero = read_ptr(slot + 0x68)
            if plausible(hero) then
                local heroId = read_int(hero + 0x50)
                local camp = read_int(hero + 0x5C)
                if heroId >= 1 and heroId <= 400 and (camp == 1 or camp == 2) then
                    local hpBase = read_ptr(hero + 0x188)
                    if plausible(hpBase) then
                        local curHp = read_int(hpBase + 0xC0)
                        local maxHp = read_int(hpBase + 0xC8)
                        if maxHp > 0 and curHp > 0 and curHp <= maxHp then
                            valid = valid + 1
                        end
                    end
                end
            end
        end
    end
    return valid
end

-- ---------------- 扫矩阵 ----------------
local function scan_matrix()
    local ranges = find_rw_ranges("libil2cpp.so")
    if #ranges == 0 then
        return nil, "没找到 libil2cpp.so 的 rw 段"
    end

    -- 取最大的 rw 段
    local best = nil
    for _, r in ipairs(ranges) do
        if best == nil or (r.stop - r.start) > (best.stop - best.start) then
            best = r
        end
    end

    local base = best.start
    local size = best.stop - best.start
    local total = math.floor(size / 8)

    gg.toast(string.format("扫矩阵：base=0x%X size=%dK", base, math.floor(size / 1024)))

    -- 分块扫，每块 4000 个地址
    local CHUNK = 4000
    for chunkStart = 0, total - 1, CHUNK do
        local addrs = {}
        local offs = {}
        for i = 0, CHUNK - 1 do
            local idx = chunkStart + i
            if idx >= total then break end
            local off = idx * 8
            addrs[#addrs + 1] = base + off
            offs[#offs + 1] = off
        end

        local vals = read_ptr_batch(addrs)
        for i, m1 in ipairs(vals) do
            if plausible(m1) then
                local ok, mat = probe_matrix(m1)
                if ok then
                    return offs[i], mat
                end
            end
        end

        if chunkStart % 100000 == 0 then
            gg.toast(string.format("矩阵扫描 %d/%d", chunkStart, total))
        end
    end

    return nil, "没找到矩阵"
end

-- ---------------- 扫英雄 ----------------
local function scan_hero()
    local ranges = find_rw_ranges("libGameCore.so")
    if #ranges == 0 then
        return nil, "没找到 libGameCore.so 的 rw 段"
    end

    local best = nil
    for _, r in ipairs(ranges) do
        if best == nil or (r.stop - r.start) > (best.stop - best.start) then
            best = r
        end
    end

    local base = best.start
    local size = best.stop - best.start
    local total = math.floor(size / 8)

    gg.toast(string.format("扫英雄：base=0x%X size=%dK", base, math.floor(size / 1024)))

    local bestValid = 0
    local bestOff = nil

    local CHUNK = 4000
    for chunkStart = 0, total - 1, CHUNK do
        local addrs = {}
        local offs = {}
        for i = 0, CHUNK - 1 do
            local idx = chunkStart + i
            if idx >= total then break end
            local off = idx * 8
            addrs[#addrs + 1] = base + off
            offs[#offs + 1] = off
        end

        local vals = read_ptr_batch(addrs)
        for i, selfL1 in ipairs(vals) do
            if plausible(selfL1) then
                local v = probe_self(selfL1)
                if v > bestValid then
                    bestValid = v
                    bestOff = offs[i]
                    gg.toast(string.format("英雄候选 off=0x%X valid=%d", bestOff, v))
                    if v >= 8 then
                        return bestOff, bestValid
                    end
                end
            end
        end
    end

    if bestValid >= 3 then
        return bestOff, bestValid
    end
    return nil, string.format("没找到英雄（最佳 valid=%d）", bestValid)
end

-- ============================================================
-- 主流程
-- ============================================================
function main()
    -- 检查 GG 是否挂到游戏
    local pkg = gg.getTargetPackage and gg.getTargetPackage() or nil
    if pkg == nil then
        gg.alert("请先把 GG 挂到游戏进程")
        return
    end

    gg.alert("当前进程：" .. pkg .. "\n\n" ..
             "请确认游戏在对局中，然后点确定开始扫描。")

    -- 扫矩阵
    local matOff, matAddr = scan_matrix()
    if matOff == nil then
        gg.alert("矩阵扫描失败：\n" .. tostring(matAddr))
    else
        gg.alert(string.format("✓ 矩阵偏移：0x%X\n地址：0x%X\n\n" ..
                  "请把这个值发给我：\nmatrix_offset=0x%X", matOff, matAddr, matOff))
    end

    -- 扫英雄
    local heroOff, heroValid = scan_hero()
    if heroOff == nil then
        gg.alert("英雄扫描失败：\n" .. tostring(heroValid))
    else
        gg.alert(string.format("✓ 英雄偏移：0x%X\n验证英雄数：%d\n\n" ..
                  "请把这个值发给我：\nself_offset=0x%X", heroOff, heroValid, heroOff))
    end

    gg.alert("扫描结束")
end

main()
