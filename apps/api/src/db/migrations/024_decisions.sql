-- 024: decisions — a finding can carry the options, the recommended one, the steps and how it is verified;
-- the Azure facts the rules need (each VM's size, region, OS and disks; list prices), read once a night.

-- JSON: { why: string[], options: [{ option, monthly, change, effort, risk, note, pick }], steps: string[], verify, hours: [...] }
ALTER TABLE ai_findings ADD COLUMN detail TEXT;

-- a VM's or disk's properties from Azure Resource Manager (size / tier, region, OS, attached disks), refreshed daily
CREATE TABLE IF NOT EXISTS azure_res_info (
  resource TEXT PRIMARY KEY,           -- lowercased resource id
  json     TEXT NOT NULL,
  error    TEXT,
  at       INTEGER NOT NULL            -- epoch ms
) WITHOUT ROWID;

-- Azure retail list prices (prices.azure.com, public), per region / SKU / currency, kept 7 days
CREATE TABLE IF NOT EXISTS azure_prices (
  key  TEXT PRIMARY KEY,               -- "vm|centralindia|Standard_D4s_v3|INR|linux" or "disk|centralindia|P10 LRS|INR"
  json TEXT NOT NULL,                  -- { payg, r1, r3, spot } per hour (VM) or { month } (disk); {} = not sold there
  at   INTEGER NOT NULL
) WITHOUT ROWID;
