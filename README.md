# 資安與登入架構基準說明 (`Program.cs`)

本文件記錄 ASP.NET Core 10 (`net10.0`) MVC 網站於 `Program.cs` 中建立的**全域資安設定、Cookie 身分驗證與九階段申請流程守門機制**。

> **重要前提**：本檔僅提供全域設定、Middleware Pipeline 與服務契約，**不包含**實際的九階段商業規則、資料庫交易或 WCF/ASMX 代理類別；且未接入正式服務前，佔位驗證器（`DenyLoginSessionValidator` / `DenyWorkflowAccessValidator`）會預設拒絕所有請求。

---

## 1. 系統架構與適用範圍

* **執行環境**：.NET 10 (`net10.0`)、Windows / IIS、同源 Razor + jQuery
* **驗證類型**：Cookie Authentication（適用自有帳號 / 既有 SOAP 驗證來源，非完整 ASP.NET Core Identity）
* **流程支援**：一般登入會員業務 + 可選匿名九階段申請（`Step1` ～ `Step9`，`Step10` 為已完成結果頁）
* **安全原則**：預設拒絕（Deny-by-default）。所有未宣告用途標記的 MVC Action 一律拒絕

---

## 2. 環境差異化參數（Debug vs. 嚴格模式）

僅當同時符合 **`#if DEBUG` 編譯** 且 **`ASPNETCORE_ENVIRONMENT=Development`** 時才會啟用放寬設定（`relaxedDevelopment = true`），其餘環境（含 Staging / Production / Release）一律套用嚴格政策：

| 參數項目 | 開發模式 (Debug + Dev) | 嚴格模式 (正式/測試) | 說明 |
| :--- | :---: | :---: | :--- |
| Session 閒置上限 | 120 分鐘 | 30 分鐘 | 非登入期限或絕對流程期限 |
| 登入票證滑動效期 | 15 分鐘 | 15 分鐘 | 精確閒置期限由伺服器登入紀錄驗證 |
| 登入絕對上限 | 120 分鐘 | 120 分鐘 | 從初次登入起算，不隨滑動延長 |
| 全域 IP 限流 (每分) | 1000 次 | 120 次 | 每個來源 IP 固定視窗 |
| 開始申請 / 送件限流 (每分) | 100 / 100 次 | 5 / 3 次 | 套用於 Step1 / Step9 POST |
| 登入 / 忘記密碼限流 (每分) | 5 / 3 次 | 5 / 3 次 | 開發環境亦保留嚴格限制 |
| OTP 發送 / 驗證限流 (每分) | 3 / 5 次 | 3 / 5 次 | 開發環境亦保留嚴格限制 |
| 單程序全域並行上限 | 128 | 64 | 不排隊 (`QueueLimit = 0`) |
| Request Body 上限 | 50 MB | 10 MB | Kestrel、IIS 與 Form 同步限制 |
| 一般 / 送件逾時 | 120s / 180s | 30s / 60s | 逾時回傳 HTTP `504` |

---

## 3. 必備組態與部署設定 (`appsettings.json`)

**非開發環境缺少必要設定時，應用程式會在啟動階段直接拋出例外拒絕啟動。**

```json
{
  "AllowedHosts": "apply.company.example",
  "Security": {
    "ApplicationName": "Company.Apply",
    "KeyDirectory": "D:\\SecureKeys\\Company.Apply",
    "SingleInstanceSession": true,
    "TrustedProxies": []
  },
  "Workflow": {
    "ExpirationMinutes": 30,
    "MaxLifetimeMinutes": 120,
    "MaxValidationAttempts": 5,
    "MaxActiveWorkflowsPerSession": 1
  }
}

```

---
---

# Security & Login Architecture Baseline (`Program.cs`)

This document outlines the **global security configurations, Cookie Authentication, and 9-step application workflow guards** defined in `Program.cs` for this ASP.NET Core 10 (`net10.0`) MVC application[cite: 1].

> **Important Prerequisite**: This file provides global settings, the middleware pipeline, and service contracts only. It does **not** contain actual 9-step business rules, database transactions, or WCF/ASMX proxy classes. Until production services are wired up, the placeholder validators (`DenyLoginSessionValidator` / `DenyWorkflowAccessValidator`) reject all requests by default[cite: 1].

---

## 1. Architecture & Scope

* **Runtime & Stack**: .NET 10 (`net10.0`), Windows / IIS, same-origin Razor + jQuery
* **Authentication Model**: Cookie Authentication (for custom account / existing SOAP authentication sources; not full ASP.NET Core Identity)
* **Supported Flows**: Authenticated member operations + optional anonymous 9-step application (`Step1`–`Step9`, with `Step10` as the completed result page)
* **Security Principle**: Deny-by-default. Any MVC action without an explicit usage attribute is rejected[cite: 1]

---

## 2. Environment-Specific Parameters (Debug vs. Strict Mode)

Relaxed settings (`relaxedDevelopment = true`) are enabled **only** when compiled with `#if DEBUG` **and** running with `ASPNETCORE_ENVIRONMENT=Development`. All other environments (Staging / Production / Release) enforce strict policies[cite: 1]:

| Parameter | Dev Mode (Debug + Dev) | Strict Mode (Prod/Test) | Description |
| :--- | :---: | :---: | :--- |
| Session Idle Timeout | 120 min | 30 min | Not the login or absolute workflow lifetime |
| Login Ticket Sliding Expiration | 15 min | 15 min | Exact idle timeout is enforced by server login records |
| Login Absolute Lifetime | 120 min | 120 min | Counted from initial sign-in; not extended by sliding |
| Global IP Rate Limit (per min) | 1000 req | 120 req | Fixed window per source IP |
| Start / Submit Rate Limit (per min) | 100 / 100 req | 5 / 3 req | Applied to Step1 / Step9 POST |
| Login / Forgot Password (per min) | 5 / 3 req | 5 / 3 req | Strictly enforced even in Development |
| OTP Send / Verify (per min) | 3 / 5 req | 3 / 5 req | Strictly enforced even in Development |
| Global Concurrency Limit | 128 | 64 | Per-process limit with no queueing (`QueueLimit = 0`) |
| Max Request Body Size | 50 MB | 10 MB | Synchronized across Kestrel, IIS, and FormOptions |
| General / Submit Timeout | 120s / 180s | 30s / 60s | Returns HTTP `504` on timeout[cite: 1] |

---

## 3. Required Configuration (`appsettings.json`)

**In non-development environments, the application throws an exception on startup if required settings are missing[cite: 1].**

```json
{
  "AllowedHosts": "apply.company.example",
  "Security": {
    "ApplicationName": "Company.Apply",
    "KeyDirectory": "D:\\SecureKeys\\Company.Apply",
    "SingleInstanceSession": true,
    "TrustedProxies": []
  },
  "Workflow": {
    "ExpirationMinutes": 30,
    "MaxLifetimeMinutes": 120,
    "MaxValidationAttempts": 5,
    "MaxActiveWorkflowsPerSession": 1
  }
}
