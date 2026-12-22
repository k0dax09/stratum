-- Stratum local JSON protocol v1. No external dependencies. Lua 5.4.
local sdk = {}
local NULL = {}
local function invalid() error("invalid Stratum message", 0) end
local function decode(s)
    if #s > 512 or not utf8.len(s) then invalid() end
    local i = 1
    local function ws()
        while s:sub(i,i):match("[ \t\r\n]") do i=i+1 end
    end
    local function hex()
        local v=s:sub(i,i+3)
        if not v:match("^%x%x%x%x$") then invalid() end
        i=i+4
        return tonumber(v,16)
    end
    local function string_value()
        if s:sub(i,i) ~= '"' then invalid() end
        i=i+1
        local parts={}
        while i <= #s do
            local c=s:sub(i,i); i=i+1
            if c=='"' then return table.concat(parts) end
            if c=='\\' then
                c=s:sub(i,i); i=i+1
                local escapes={['"']='"',['\\']='\\',['/']='/',b='\b',f='\f',n='\n',r='\r',t='\t'}
                if c=='u' then
                    local cp=hex()
                    if cp >= 0xd800 and cp <= 0xdbff then
                        if s:sub(i,i+1) ~= '\\u' then invalid() end
                        i=i+2
                        local low=hex()
                        if low < 0xdc00 or low > 0xdfff then invalid() end
                        cp=0x10000 + (cp-0xd800)*1024 + low-0xdc00
                    elseif cp >= 0xdc00 and cp <= 0xdfff then invalid() end
                    c=utf8.char(cp)
                else c=escapes[c] or invalid() end
            elseif c:byte()<32 then invalid() end
            parts[#parts+1]=c
        end
        invalid()
    end
    local function value(depth)
        if depth>8 then invalid() end
        ws(); local c=s:sub(i,i)
        if c=='"' then return string_value()
        elseif c=='{' then
            i=i+1; ws(); local result={}
            if s:sub(i,i)=='}' then i=i+1; return result end
            while true do
                ws(); local key=string_value()
                if result[key]~=nil then invalid() end
                ws(); if s:sub(i,i)~=':' then invalid() end
                i=i+1; result[key]=value(depth+1); ws()
                c=s:sub(i,i); i=i+1
                if c=='}' then return result end
                if c~=',' then invalid() end
            end
        elseif s:sub(i,i+3)=="null" then i=i+4; return NULL
        elseif s:sub(i,i+3)=="true" then i=i+4; return true
        elseif s:sub(i,i+4)=="false" then i=i+5; return false
        elseif c=="1" then i=i+1; return 1 -- only valid number in these contracts
        else invalid() end
    end
    local result=value(0); ws()
    if i<=#s then invalid() end
    return result
end
local function keys(o, names)
    if type(o)~="table" or o==NULL then invalid() end
    local seen=0
    for k in pairs(o) do if not names[k] then invalid() end; seen=seen+1 end
    local expected=0
    for _ in pairs(names) do expected=expected+1 end
    if seen~=expected then invalid() end
end
local function atom(x, pattern, max)
    return type(x)=="string" and #x>=1 and #x<=max and x:match(pattern)~=nil
end
local function quote(s)
    return '"' .. s:gsub('[%z\1-\31\\"]', function(c)
        if c=='"' or c=='\\' then return '\\'..c end
        return ("\\u%04x"):format(c:byte())
    end) .. '"'
end
function sdk.reply(kind, input, id)
    local o=decode(input)
    if kind=="ping" then
        keys(o,{id=true,protocol=true,schema=true,payload=true})
        if not atom(o.id,"^[A-Za-z0-9_-]+$",64) or o.id=="os_release" or o.id=="os-release"
            or o.id~=id or o.protocol~=1 or o.schema~="ping" or o.payload~="ping" then invalid() end
        return '{"id":'..quote(o.id)..',"protocol":1,"schema":"ping","payload":"pong"}'
    elseif kind=="package_request" then
        keys(o,{package=true,desired_version=true,observation=true})
        local function version(x) return atom(x,"^[A-Za-z0-9:._+~%^-]+$",128) end
        if not atom(o.package,"^[A-Za-z0-9][A-Za-z0-9@._+%-]*$",128) or not version(o.desired_version)
            or type(o.observation)~="table" then invalid() end
        local obs=o.observation
        if obs.state=="installed" then
            keys(obs,{state=true,version=true}); if not version(obs.version) then invalid() end
            return quote(obs.version==o.desired_version and "match" or "mismatch")
        end
        keys(obs,{state=true})
        if obs.state~="missing" and obs.state~="query_error" then invalid() end
        return quote(obs.state)
    elseif kind=="verdict" then
        if o~="match" and o~="mismatch" and o~="missing" and o~="query_error" then invalid() end
        return quote(o)
    elseif kind=="os_release" then
        if type(o)~="table" or type(o.id)~="string" then invalid() end
        if o.version_id~=nil then keys(o,{id=true,version_id=true}) else keys(o,{id=true}) end
        if o.version_id~=nil and o.version_id~=NULL and type(o.version_id)~="string" then invalid() end
        return '{"id":'..quote(o.id)..',"version_id":'..(type(o.version_id)=="string" and quote(o.version_id) or "null")..'}'
    else invalid() end
end
function sdk.run(kind,id)
    local input=io.read(513) or ""
    local out=sdk.reply(kind,input,id).."\n"
    if #out>512 then invalid() end
    io.write(out); io.flush()
end

return sdk
