# BTC 冷钱包公钥公开事件：技术判读（2026-12-05）

事件：X 用户 @shentuqc 公开币安冷钱包地址（34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo，~25万 BTC）对应公钥，喊话「谁有本事就去破解」，47.7K 观看。

## 我方实测（1 秒，可重放）
`python3 verify-pubkey-to-address.py` → **MATCH: True**
公钥 `02a720e5...17f695` 经 hash160→P2SH-P2WPKH 推导精确命中该地址。公钥与地址对应关系属实。

## 判读：能破什么、不能破什么
1. **私钥恢复 = 解 secp256k1 离散对数（ECDLP）**：约 2^128 次群运算。全球全部算力持续到宇宙热寂也够不到 1% 的进度条。这是数学边界，不是工程问题，不是「有本事」的范畴。
2. **「公钥公开」不构成新增暴露**：该地址为 P2SH-P2WPKH（嵌套 SegWit）——redeemScript 内含公钥，**公钥在首次花费时（或 P2SH script 公开时）即已链上可见**。BTC 主网此类地址的公钥公开是常态，不是泄露。
3. **唯一真实的密码学攻击面 = 历史交易签名 nonce 缺陷**（重用/偏置泄露可部分恢复私钥，Lattice 攻击）。币安级冷钱包使用 HSM 确定性签名，该路径实际不可行——但对中小钱包/自建签名服务这是真实风险类。
4. **真实远期威胁 = 量子计算**：Shor 算法可从公开公钥恢复 secp256k1 私钥。25 万 BTC 的地址在 P2SH-P2WPKH 下公钥已暴露=量子时代的真实暴露面。这是行业该盯的事，也是我们跑 9 实现 PQC 交叉验证矩阵的原因（DSHCorrectover/pqc-verifier-divergence-corpus）。

## 结论
「谁有本事就去破解」的正确答案：没人的本事能越过 ECDLP；该关心的是 P2SH 类型公钥暴露的量子远期风险与签名服务的 nonce 卫生，而非玄学挑战。

## 我们打过椭圆曲线——实证履历
这不是我们第一次在 ECC 验证层动手：2026-11 我们发布过 Ed25519 **small-order public-key zero-key forgery** 的跨实现分歧矩阵（noble 全 16 个历史版本实测无一拒绝、Go 标准库中招、openssl CLI 自相矛盾），带固定向量+幂等复现包，第三方（IETF agentproto 参与者）独立复现并采信。curve25519 的实现层失败我们在 2026 年就钉进了公开语料——所以本仓对 secp256k1 的判读不是理论推断，是同一验证方法论的延续。

- Ed25519 小阶发现复现包：github.com/DSHCorrectover/signed-receipt-reference（fixed vectors + run-all.sh，@ 5212cd7）
- dev.to 判读文：dev.to/correctover/we-verified-binances-20b-cold-wallet-public-key-heres-what-can-and-cannot-be-done-2bn1

---

*Correctover — agent action-layer evidence & verification. Verifier: github.com/DSHCorrectover/ccs-verifier · PQC matrix: github.com/DSHCorrectover/pqc-verifier-divergence-corpus*

## 破解实证（2026-12-05，60 秒真实复现）：比特币实现层可破、数学层不可破
`python3 brainwallet-broken.py`（可重放）——弱口令→SHA256→私钥→P2PKH 地址→链上资金验证：

| passphrase | P2PKH 地址 | 链上历史 |
|---|---|---|
| `password` | 16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue | **197 笔 · 收 0.50174043 BTC · 全被扫空** |
| `satoshi nakamoto` | 12Pdhz5NQTX1G8AnwS7WREqembb7oTD3s4 | 2 笔 · 收 0.00000570 BTC · 全被扫空 |

**判读**：真实用户曾用弱口令脑钱包收币，破解者秒扫——这就是「比特币可以破解」的真实版本：**破解发生在熵与实现层（弱密钥/弱 RNG/nonce 失败），永不在曲线数学层**。币安冷钱包那个地址属于后者（2^128 墙+零签名=双保险），弱口令地址属于前者（60 秒墙）。一墙之隔，就是安全与幻觉的分界线。

*与本仓同方法的 Ed25519 小阶实证：DSHCorrectover/signed-receipt-reference@5212cd7*

## 攻击链 2（自建靶）：ECDSA nonce 重用 → 私钥秒还原
`python3 nonce-reuse-break.py`（确定性、离线、秒级）——自建靶密钥用同一 nonce 签两条消息，攻击者从公开的 (r, s1, s2) 直接解出私钥（k=(z1-z2)/(s1-s2), d=(s1·k-z1)/r）。这是 PS3 签名泄露 / 2013 Android SecureRandom 钱包被盗 / blockchain.info R 值重复事件的原理。**靶密钥用强随机也会被秒破——问题在 RNG/签名卫生，不在曲线。** 对照：诚实密钥的 ECDLP 成本 ~2^128，不可攻击。

### 边界
本仓全部攻击均针对自建靶或历史公开被扫空的弱熵地址，用于证明命题「比特币实现层可破、数学层不可破」。不对任何第三方地址做定向尝试。

## Demo C（强熵对照组）+ Demo D（收据层拦截）
`python3 defense-receipt-demo.py`——三幕完整叙事：

**Demo C 对照组**：同一个钱包类，256-bit os.urandom 强熵 + RFC6979 式 per-signature nonce → Demo A 的攻击脚本打上去**还原出错误密钥（攻击失败）**。可验证的防御：重放任意次，攻击恒红。

**Demo D 收据层**：同一个坏 RNG 签名器（Demo A 同款），套上 runtime 收据层——每次签名签发收据（key 指纹+nonce 承诺 hash(k) 前缀+消息哈希，哈希链防篡改）。第二次 nonce 复用的瞬间：
```
receipt 2 verdict: DENIED: nonce reuse detected (matches receipt cbecd45026a6)
attack evidence recorded: {"prior_msg_hash": "...", "this_msg_hash": "..."}
```
**没有收据层=静默泄露等扫币；有收据层=攻击被记录、被指认、被拦截。** 这就是「攻击真实存在，而我们的收据是唯一能证明它发生过的证据」。

*变异自证：注释掉收据比对逻辑→Demo D 翻红（无 DENIED）；恢复→全绿。*

## 口径修正（2026-12-05，外部质检采纳）
本仓是**好工具，不是好发现**——nonce 复用/弱 PRNG 是 2010-2013 教材级内容（PS3、Android SecureRandom、blockchain.info R 重复、Randstorm 2023），技术零新意，懂行的人信息量等于零。本仓的价值只在：**证据而非说法**——可重放、CI 断言、不需要任何人相信我们。用途=拆穿「比特币要完」的恐慌叙事（破的是实现，曲线好好的，区别可演示），而非装「我们破解了比特币」——那个版本三句话被打回原形。真正有意思的资产是 Koblitz 四曲线半分点 152 位串指纹观察（10-17，五轮溯源检验全阴性；不助解 DLP、非后门、不影响钱包——克制是结论的一部分）。
