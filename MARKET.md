# JoeLog U.S. Addressable Market Assessment

- Status: Preliminary market-sizing assessment
- Date: 2026-08-28
- Geography: United States
- Scope: Firearm inventory software for private collectors, Type 03 collector licensees, and home-based or low-volume Type 01/02 FFLs

## 1. Executive Summary

JoeLog addresses two related but economically different markets:

1. Private firearm collectors who want inventory, provenance, document, insurance, estate, and family-sharing tools.
2. Federal firearms licensees who need regulated acquisition and disposition records, especially Type 03 collectors and home-based or low-volume Type 01/02 dealers and pawnbrokers.

The practical U.S. serviceable addressable market is estimated at approximately **$75 million to $435 million in annual recurring revenue (ARR)**. A reasonable central planning estimate is **$175 million to $225 million ARR**.

This is likely a meaningful bootstrapped or focused SaaS market. It is probably not a billion-dollar standalone software category without expansion into larger dealers, manufacturers, insurance, estate administration, payments, compliance services, or other adjacent markets.

| Segment | Potential customers | Plausible annual price | Addressable ARR |
| --- | ---: | ---: | ---: |
| Serious private collectors | 2-5 million | $30-$80 | $60M-$400M |
| Type 03 C&R FFL holders | 50,000-60,000 | $150-$300 | $8M-$18M |
| Home-based/low-volume Type 01/02 FFLs | 20,000-35,000 | $200-$500 | $4M-$18M |
| **Practical U.S. serviceable market** |  |  | **Approximately $75M-$435M** |

The ranges are directional rather than forecasts. In particular, no authoritative public dataset directly counts either serious collectors willing to buy software or "kitchen-table" FFLs.

## 2. Private Collector Market

Pew Research Center reported in 2024 that 32% of U.S. adults personally owned a firearm, based on its June 2023 survey. Applied to an adult population of roughly 260 million, this suggests approximately **83-85 million firearm owners**.

Pew also reported that 15% of firearm owners considered collecting a major reason for ownership. That implies approximately **12.5 million self-identified collectors**:

```text
84 million firearm owners x 15% = 12.6 million collectors
```

An earlier 2015 Harvard/Northeastern survey estimated that 7.7 million Americans owned between eight and 140 firearms. Although the estimate is old and its definition does not exactly match "collector," it supports the existence of a multi-million-person segment with enough inventory complexity to benefit from dedicated software.

Not every collector is a software buyer. Many owners have small collections, use spreadsheets or paper, do not perceive an inventory problem, or will reject cloud storage on privacy grounds. Applying a 15-40% relevance and willingness-to-pay filter to the self-identified collector population gives a practical customer pool of approximately **2-5 million people**.

At $30-$80 per year, the corresponding private-collector opportunity is:

```text
2 million x $30/year = $60 million ARR
5 million x $80/year = $400 million ARR
```

The broad theoretical market of all 12.5 million self-identified collectors would be approximately $375 million to $1 billion annually at $30-$80 per year. This should not be presented as the practical serviceable market because it assumes nearly universal category adoption.

## 3. Federal Firearms Licensee Market

ATF publishes monthly lists of active federal firearms licensees by license type. Recent aggregate levels have been approximately:

- 50,000-55,000 Type 01 dealers and Type 02 pawnbrokers.
- 50,000-60,000 Type 03 collectors of curios and relics (C&R).

These ranges should be refreshed from the current ATF downloadable license file before they are used in an investor presentation or operating forecast.

### Type 03 collectors

Type 03 holders are unusually strong prospects because their collecting activity creates mandatory recordkeeping needs while their behavior and collection sizes may resemble serious private collectors. At 50,000-60,000 licensees and $150-$300 per year, this segment represents approximately **$8 million to $18 million ARR**.

### Home-based and low-volume Type 01/02 FFLs

ATF does not publish a "kitchen-table FFL" classification. The estimate therefore assumes that 40-65% of Type 01/02 licensees are home-based or sufficiently low-volume to fit the target product:

```text
50,000-55,000 Type 01/02 licensees x 40-65% = approximately 20,000-35,000 prospects
```

At $200-$500 per year, this produces approximately **$4 million to $18 million ARR**.

This is the weakest population assumption in the assessment. It should be validated by analyzing the ATF license-address dataset, classifying residential versus commercial addresses, and interviewing licensees about annual acquisition volume and current recordkeeping systems.

## 4. Recommended Annual Pricing Model

JoeLog should initially bill annually only. Annual billing fits the relatively low price points, reduces payment-processing costs, and avoids presenting a $3 monthly charge for a product whose value is durable recordkeeping rather than daily activity.

| Plan | Annual price | Firearm records | Documents and media | Primary value |
| --- | ---: | ---: | --- | --- |
| Starter | $0 | 25 | None | Basic inventory and CSV export |
| Collector | $30 | Unlimited | 250 MB | Insurance/PDF reports and limited photographs |
| Collector Plus | $100 | Unlimited | 10 GB | Documents, richer media, collaboration, estate access, and audit history |
| C&R | $250 | Unlimited | 10 GB | Type 03 bound books, regulated exports, and correction history after compliance validation |

The free limit should count firearms, not generic records such as contacts, locations, or possession events. A 25-firearm limit keeps the product genuinely useful while moving serious collectors toward a paid plan. A 100-firearm free limit would include much of the likely paying market and substantially weaken conversion.

Collector should include limited media rather than prohibit all uploads. Photographs are central to insurance, theft recovery, and identification, so excluding them from the first paid plan would leave little product value beyond a spreadsheet. Storage quotas also create a clearer upgrade path than a binary upload restriction.

Collector Plus should be differentiated by workflows, not storage alone. Collaboration, designated estate access, provenance documents, immutable history, and richer reports provide reasons to pay $100 per year even when storage costs are low.

The C&R plan is a separate regulated product rather than another storage tier. It should not be offered or marketed with compliance claims until the required legal and independent compliance reviews are complete.

### Pricing evidence

Public competitor pricing observed on 2026-08-28 provides evidence for the assumed ranges:

| Product and segment | Published price |
| --- | ---: |
| Logbooks for Guns personal collector | $3/month or $30/year |
| Logbooks for Guns Type 03 collector | $30/month or $300/year |
| Logbooks for Guns dealer, highlighted 1,000-acquisition tier | $28/month or $280/year |
| GUNTRACK cloud collector plans | Approximately $30-$100/year for common tiers |
| GUNTRACK desktop collector plans | Approximately $40-$150/year |

Private collector pricing is constrained by free mobile products, spreadsheets, and low urgency. FFL pricing can be materially higher because recordkeeping is mandatory, the cost of errors is high, and switching systems carries operational risk.

## 5. Obtainable Market Scenarios

The serviceable obtainable market depends more on distribution, trust, onboarding, and compliance credibility than on total firearm ownership. The following projections use the midpoint of the serious private collector estimate, **3.5 million potential customers**, and treat TAM penetration as paid accounts. They assume 70% of paid accounts choose Collector at $30 per year and 30% choose Collector Plus at $100 per year, producing blended annual revenue per paid account of **$51**:

```text
(70% x $30) + (30% x $100) = $51 blended annual revenue per paid account
```

| Private collector TAM penetration | Paid accounts | Collector at $30 | Collector Plus at $100 | Projected ARR |
| ---: | ---: | ---: | ---: | ---: |
| 0.01% | 350 | 245 | 105 | $17,850 |
| 0.03% | 1,050 | 735 | 315 | $53,550 |
| 0.05% | 1,750 | 1,225 | 525 | $89,250 |
| 0.10% | 3,500 | 2,450 | 1,050 | $178,500 |

The free plan is excluded from these paid-account percentages. Free adoption should be modeled separately because it creates storage, support, and conversion costs without ARR.

As a second cross-check, applying market share directly to the broader **$175 million to $225 million central ARR TAM** from this assessment gives:

| Broader TAM share | Projected ARR |
| ---: | ---: |
| 1% | $1.75M-$2.25M |
| 3% | $5.25M-$6.75M |
| 5% | $8.75M-$11.25M |

The private collector table models plausible early penetration below 1%. The broader table illustrates longer-term category-share outcomes and includes licensed accounts with greater annual revenue, so it should not be compared row-for-row with the private collector scenarios. Both projections exclude setup, migration, payment, excess storage, and professional-service revenue. They are market-share scenarios, not revenue forecasts; reaching even 0.10% requires strong trust, distribution, activation, and retention.

## 6. Recommended Initial Positioning

JoeLog's strongest initial market is likely:

- Serious private collectors with enough firearms and documents to outgrow a spreadsheet.
- Families managing shared collections, possession, inheritance, and estate continuity.
- Collectors who need insurance-ready inventories, provenance, valuations, receipts, photographs, and exports.
- Type 03 C&R holders who combine collector behavior with regulated recordkeeping.

Home-based Type 01/02 dealers are a smaller but higher-value expansion market. JoeLog must not market itself as ATF compliant or as a production electronic bound-book system until qualified firearms-compliance counsel and an independent assessor validate the workflows, controls, exports, operational procedures, and current regulatory requirements. This is consistent with the compliance gates in [PLAN.md](PLAN.md).

Privacy is a central product and go-to-market issue, not merely a security feature. Research should test demand for local-only storage, end-to-end encrypted backups, customer-held encryption keys, clear data-deletion guarantees, and an explicit policy against selling or monetizing inventory data.

## 7. Key Risks and Unknowns

- **Willingness to pay:** The number of firearm owners substantially overstates the number who perceive an inventory problem and will buy software.
- **Privacy resistance:** Some of the best-qualified collectors may be the least willing to put firearm records in a hosted service.
- **Home-based FFL count:** The 40-65% estimate is an unvalidated modeling assumption, not an ATF statistic.
- **Segment overlap:** Some Type 03 and Type 01/02 licensees are also included in the private collector population. Segment ARR should not be added without accounting for overlap.
- **Compliance cost:** FFL revenue brings legal review, auditability, retention, security, customer support, and product-liability burdens absent from a basic personal inventory product.
- **Old collection-size data:** The detailed Harvard/Northeastern ownership-distribution research dates to 2015 and should be treated as directional.
- **Competitor validation:** Published prices demonstrate market offers, not customer counts, retention, profitability, or proven demand at those prices.

## 8. Validation Plan

Before relying on the central estimate for investment or hiring decisions:

1. Download the latest complete ATF FFL listing and count licensees by type.
2. Classify a statistically useful sample of Type 01/02 premises as residential or commercial without retaining or publishing personal addresses.
3. Interview at least 20 serious private collectors, 10 Type 03 holders, and 10 home-based Type 01/02 dealers.
4. Test the $30 Collector and $100 Collector Plus offers using a landing page and refundable preorder or high-intent waitlist.
5. Test whether a 25-firearm free limit and 250 MB Collector storage quota create useful activation and upgrade behavior.
6. Test a separate $250 annual C&R offer emphasizing bound-book exports, correction history, documents, and audit readiness.
7. Measure import completion, first-five-record activation, document attachment, export usage, paid conversion, and 90-day retention.
8. Obtain qualified legal and independent compliance review before testing dealer compliance claims.

## 9. Sources

Sources were reviewed on 2026-08-28 unless otherwise noted.

1. Pew Research Center, [Key facts about Americans and guns](https://www.pewresearch.org/short-reads/2024/07/24/key-facts-about-americans-and-guns/), July 24, 2024. Reports 32% personal firearm ownership and that 15% of owners cite collecting as a major reason.
2. Gallup, [What Percentage of Americans Own Guns?](https://news.gallup.com/poll/264932/percentage-americans-own-guns.aspx), November 13, 2020. Reports 32% personal ownership and 44% household ownership, providing a cross-check on Pew's ownership rate.
3. ATF, [Data & Statistics](https://www.atf.gov/resource-center/data-statistics). Index of federal firearms licensee listings, firearms commerce reports, and other ATF datasets.
4. ATF, [Federal Firearms Listings](https://www.atf.gov/firearms/listing-federal-firearms-licensees). Monthly downloadable lists of active licensees by state and license type.
5. ATF, [Firearms Commerce in the United States: Annual Statistical Update 2024](https://www.atf.gov/media/22706/download). Aggregate firearms-industry and license statistics; the downloadable PDF should be checked directly when refreshing license counts.
6. The Guardian, [Gun inequality: US study charts rise of hardcore super owners](https://www.theguardian.com/us-news/2016/sep/19/us-gun-ownership-survey), September 19, 2016. Coverage of the 2015 Harvard/Northeastern survey, including its estimate of 7.7 million owners with eight to 140 firearms.
7. The Trace, [Why a New Survey From Harvard and Northeastern Is the Most Authoritative Assessment of American Gun Ownership in 20 Years](https://www.thetrace.org/2016/09/harvard-northeastern-gun-ownership-survey-research/), September 19, 2016. Methodology and findings from the same survey.
8. Small Arms Survey, [Estimating Global Civilian-held Firearms Numbers](https://www.smallarmssurvey.org/resource/estimating-global-civilian-held-firearms-numbers), June 2018. Context for the scale of U.S. and global civilian firearm holdings.
9. Logbooks for Guns, [Pricing](https://www.logbooksforguns.com/pricing). Public pricing for personal, Type 03 collector, dealer, manufacturer, and importer plans.
10. GUNTRACK, [Pricing](https://www.guntrack.app/pricing). Public pricing for local desktop, cloud, and mobile firearm inventory products.

## 10. Interpretation

The most defensible conclusion is not that every firearm owner is a prospect. It is that the United States contains a multi-million-person serious-collector segment plus roughly 70,000-95,000 potentially relevant licensed accounts. That supports a substantial niche SaaS business if JoeLog can earn trust, make initial data entry tolerable, demonstrate durable exports and backups, and satisfy the much higher compliance bar required for licensed dealers.