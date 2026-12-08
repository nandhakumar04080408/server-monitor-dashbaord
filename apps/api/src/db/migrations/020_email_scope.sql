-- An email recipient can get only the alerts of chosen servers / processes / APIs (scoped = 1), instead of every alert.
-- scope: {"servers":[id…],"processes":[id…],"services":[id…],"cost":bool}
ALTER TABLE email_recipients ADD COLUMN scoped INTEGER NOT NULL DEFAULT 0;
ALTER TABLE email_recipients ADD COLUMN scope TEXT NOT NULL DEFAULT '{}';
