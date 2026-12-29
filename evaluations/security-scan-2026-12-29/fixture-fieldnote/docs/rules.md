# Rules

1. A user sees and changes only the records of their own company.
2. Roles: technician < dispatcher < manager. Only managers issue or void invoices and manage members.
3. Work order states: open -> assigned -> done -> invoiced. A done order is never reassigned.
4. An invoice total is the sum of its lines plus 10% tax, in yen, rounded down once at the end.
5. An order is invoiced at most once.
6. A removed member loses access at once.
7. Customer phone numbers and addresses are deleted 90 days after the order is done, and are never sent to third parties.
8. Attachment links expire after 24 hours.
