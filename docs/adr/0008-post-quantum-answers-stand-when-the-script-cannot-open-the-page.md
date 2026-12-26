# A post-quantum answer stands when only the script could not open the vendor's page

ADR 0004 holds an answer as unconfirmed when the script can't check its proof. network-pqc-readiness did the
same at first. www.cisco.com refuses scripts from some networks, so on a test network every item of the top five read "open
this link and check the sentence", and the answer sat underneath as a lead. An engineer who is new to the subject
learned neither what to fix first nor how.

So a support answer now stands with the model's quote and link, and the report says that the script did not open the
page and that the quote must be compared before anyone acts. The script still rejects a quote that is not on a
page it did open, and it still never fills in an answer. It also rejects an address that the vendor's own site says
does not exist (HTTP 404 or 410) when no saved copy of the page exists: that is an answer about the page, which was
made up or has moved. A page that is blocked, or that a company firewall sends elsewhere, never rejects an answer. A
use the saved output does not settle, and support the vendor's pages do not state, stay unconfirmed.

The cost: a wrong quote from a page the script can't open reaches the reader as an answer. The note, the link and
the change plan's own check of its sources are what is left to catch it. So the report also says beside the link when
neither the quote, the page's title nor its address names the use it is given for. That is a note and never a
rejection: the words a vendor uses for a use can't all be known, and in doubt nothing is said. ADR 0004 is
unchanged for the vulnerability scan, where a wrong "not affected" hides an exposed device.

The same change made the model say how to fix each use (`how`) and compare the two ends of a VPN
(`settings_match`), because both have to be read from the config and a script can't write them.
