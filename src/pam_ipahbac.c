/*
    Copyright © 2015 Rui Miguel Silva Seabra

    This file is part of PAM IPA HBAC.

    PAM IPA HBAC is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    PAM IPA HBAC is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with PAM IPA HBAC.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <syslog.h>
#include <sys/types.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include <config.h>

#include <ldap.h>
#ifdef AIX_BUILD
#include <ldapssl.h>
#define LDAP_OPT_SUCCESS LDAP_SUCCESS
char *keydbpw=NULL;
#endif

#include "pam_ipahbac.h"

// yes, only supports ASCII for now
int is_dangerous_char(char c) {
	if(33 <= c && c <= 126) return 0;
	return 1;
}

// yes, only supports ASCII for now
int dangerous_str(char* str) {
	size_t i;
	size_t length = strlen(str);
	if(length >= LEN) return 0;
	//if (debug) syslog(LOG_DEBUG, "LPAM_IPAHBAC: ength of %s is %d\n", str, length);
	for(i=0; i < length; i++) {
		if(is_dangerous_char(str[i])) {
			//printf("DANGER with %d!\n", str[i]);
			if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Danger with %d!\n", str[i]);
			return 1;
		}
	}
	return 0;
}

#if defined(SOLARIS_BUILD)
 #if defined(SOLARIS_OLD)
	/* Written by Kaveh R. Ghazi <ghazi@caip.rutgers.edu> */
    char *
    strndup (const char *S, size_t n)
    {
	char *result;
	size_t len = strlen (S);

	if (n < len)
	 len = n;

	result = (char *) malloc (len + 1);
	if (!result)
	 return 0;

	memcpy (result, S, len);
	result[len] = '\0';
	return(result);
    }
 #endif
#endif


FILE* secure_open_file(const char *filepath) {
	struct stat sb;
	FILE* the_file = NULL;
	int fd = -1;

	the_file = fopen(filepath, "r");
	if (!the_file) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Failed to open %s: %s", filepath, strerror(errno));
		return NULL;
	}

	fd = fileno(the_file);

	if (fstat(fd, &st) < 0) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Failed to read file attributes for %s.", filepath);
		fclose(the_file);
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		syslog(LOG_ERR, "PAM_IPAHBAC: %s is not a regular file.", filepath);
		fclose(the_file);
		return -1;
	}
	if (st.st_uid != 0) {
		syslog(LOG_ERR, "PAM_IPAHBAC: %s is not owned by root.", filepath);
		fclose(the_file);
		return -1;
	}

	// if (st.st_mode & (S_IRWXG | S_IRWXO)) {
	if (st.st_mode & S_IRWXO) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Insecure permissions. Others access is enabledfor %s.", filepath);
		fclose(the_file);
		return -1;
	}

	return the_file;
}

int hbac_check_memberservice(LDAP* ld, const char* base, LDAPMessage* entry, char* attr, const char* name) {
	int i,pos,retval;
	char** values=NULL;
	char dn[LEN];
	int found=0;
	char groupbase[LEN];
	char filter[LEN];
	char* attrs[] = { "member", NULL } ;
	char group[LEN];
	char* index=NULL;
	LDAPMessage* msg=NULL;

	// create the user DN to match and the group base
	if(0 > snprintf(dn, LEN, "cn=%s,cn=hbacservices,cn=hbac,%s", (char*)name, (char*)base)) return 0;
	if(0 > snprintf(groupbase, LEN, "cn=hbacservicegroups,cn=hbac,%s", (char*)base)) return 0;
	values = ldap_get_values(ld, entry, attr);
	for(i=0; values[i] != NULL; i++) {
		index=strstr(values[i], "cn=hbacservicegroups");
		if(index) {
			// find out the length of the group cn so it can be extracted into 'group'
			pos=0;
			while(values[i][3+pos++] != ',') ;
			if(0 > snprintf(group, pos, "%s", values[i]+3)) return 0;

			// search on ldap whether user dn is a member of the group
			if(0 > snprintf(filter, LEN, "(&(objectclass=*)(cn=%s)(member=%s))", group, dn)) return 0;
			if( (retval=ldap_search_s(ld, groupbase, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg)) == LDAP_SUCCESS) {
				if( ldap_count_entries(ld, msg) > 0 ) {
					//printf("MATCH SVC %s on group %s\n", dn, values[i]);
					found=1;
				}
			} else { syslog(LOG_ERR, "PAM_IPAHBAC: Error in LDAP search: %s\n", ldap_err2string(retval)); }
			if(msg != NULL) ldap_msgfree(msg);
		} else {
			index=strstr(values[i], "cn=hbacservices");
			if(index && strncmp(values[i], dn, LEN) == 0 ) {
				//printf("MATCH SVC %s\n", dn);
				found=1;
			}
		}

	}

	return found;
}

int hostgroup_check_member(LDAP* ld, const char* base, char* group, char* dn, int depth) {
	int i,retval;
	char* attrs[] = { "member", NULL } ;
	char* attr = NULL;
	char* start = NULL;
	char* end = NULL;
	char** values=NULL;
	char filter[LEN];
	char subgroup[LEN];
	LDAPMessage* msg=NULL;
	LDAPMessage* entry=NULL;
	BerElement* ber=NULL;

	if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Deepdiving hostgroup membership in hostgroup_check_member: %s in %s\n", dn, group);
	if(!depth) {
	//  MAX_DEPTH has been depleted, there are too many groups within groups, fail.
		syslog(LOG_ERR, "PAM_IPAHBAC: Max depth (%d) reached while deepdiving hostgroup membership in hostgroup_check_member for %s\n", MAX_DEPTH, dn);
		return 0;
	}

	// fail if snprintf fails
	if(0 > snprintf(filter, LEN, "(&(objectclass=ipahostgroup)(cn=%s))", group)) return 0;
	if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: FILTER %s\n", filter);

	// search on ldap whether host dn is a member of the host group
	if( (retval=ldap_search_s(ld, base, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg)) == LDAP_SUCCESS) {
	if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_search_s has %d entries\n", ldap_count_entries(ld, msg));
		for(entry = ldap_first_entry(ld, msg); entry != NULL; entry = ldap_next_entry(ld, entry)) {
	if(debug) syslog(LOG_DEBUG,"PAM_IPAHBAC: PROCESSING AN ENTRY\n");
			for(attr = ldap_first_attribute(ld, entry, &ber); attr != NULL; attr = ldap_next_attribute(ld, msg, ber)) {
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: PROCESSING AN ATTR: %s\n", attr);
				if( strncmp(attr, "member", 6) == 0) {
					values = ldap_get_values(ld, entry, attr);
					for(i=0; values[i] != NULL; i++) {
						if(strstr(values[i], "fqdn=")) {
							if(strncmp(values[i], dn, LEN) == 0) {
								if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Found %s while deepdiving hostgroup membership in hostgroup_check_member in group %s\n", dn, group
);
								return 1;
							}
						} else {
							// FIXME: this substring extraction for the subgroup name has a security bug if you don't trust your LDAP admins
							// TODO: check 'end' and the 'end - start' subtraction to make sure there are proper values
							start  = values[i]+3;
							end = strstr(values[i], ",");
							memcpy(subgroup, start, end - start );
							subgroup[end - start] = '\0';
							if( hostgroup_check_member(ld, base, subgroup, dn, depth-1)) return 1;
						}
					}
				}
			}
		}
	} else { syslog(LOG_ERR, "PAM_IPAHBAC: Error in LDAP search in hostgroup_check_member: %s\n", ldap_err2string(retval)); }
	if(msg != NULL) ldap_msgfree(msg);

	return 0;
}

int hbac_check_memberhost(LDAP* ld, const char* base, LDAPMessage* entry, char* attr, char* name) {
	int i,pos,retval;
	char** values=NULL;
	char dn[LEN];
	int found=0;
	char groupbase[LEN];
	char filter[LEN];
	char* attrs[] = { "member", NULL } ;
	char group[LEN];
	char* index=NULL;
	LDAPMessage* msg=NULL;

	// create the user DN to match and the group base
	if(0 > snprintf(dn, LEN, "fqdn=%s,cn=computers,cn=accounts,%s", (char*)name, (char*)base)) return 0;
	if(0 > snprintf(groupbase, LEN, "cn=hostgroups,cn=accounts,%s", (char*)base)) return 0;
	values = ldap_get_values(ld, entry, attr);
	for(i=0; values[i] != NULL; i++) {
		index=strstr(values[i], "cn=hostgroups");
		if(index) {
			// find out the length of the group cn so it can be extracted into 'group'
			pos=0;
			while(values[i][3+pos++] != ',') ;
			if(0 > snprintf(group, pos, "%s", values[i]+3)) return 0;

			found = hostgroup_check_member(ld, groupbase, group, dn, MAX_DEPTH);
			if(found) return 1;

		} else {
			index=strstr(values[i], "cn=computers");
			if(index && strncmp(values[i], dn, LEN) == 0 ) {
				//printf("MATCH HOST %s\n", dn);
				return 1;
			}
		}

	}

	return 0;
}

int hbac_check_memberuser(LDAP* ld, const char* base, LDAPMessage* entry, char* attr, const char* name) {
	int i,pos,retval;
	char** values=NULL;
	char dn[LEN];
	int found=0;
	char groupbase[LEN];
	char filter[LEN];
	char* attrs[] = { "member", NULL } ;
	char group[LEN];
	char* index=NULL;
	LDAPMessage* msg=NULL;

	// create the user DN to match and the group base
	if(0 > snprintf(dn, LEN, "uid=%s,cn=users,cn=accounts,%s", (char*)name, (char*)base)) return 0;
	if(0 > snprintf(groupbase, LEN, "cn=groups,cn=accounts,%s", (char*)base)) return 0;
	values = ldap_get_values(ld, entry, attr);
	for(i=0; values[i] != NULL; i++) {
		index=strstr(values[i], "cn=groups");
		if(index) {
			// find out the length of the group cn so it can be extracted into 'group'
			pos=0;
			while(values[i][3+pos++] != ',') ;
			if(0 > snprintf(group, pos, "%s", values[i]+3)) return 0;

			// search on ldap whether user dn is a member of the group
			if(0 > snprintf(filter, LEN, "(&(objectclass=posixgroup)(cn=%s)(member=%s))", group, dn)) return 0;
			if( (retval=ldap_search_s(ld, groupbase, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg)) == LDAP_SUCCESS) {
				if( ldap_count_entries(ld, msg) > 0 ) {
					//printf("MATCH USER %s on group %s\n", dn, values[i]);
					found=1;
				}
			} else { syslog(LOG_ERR, "PAM_IPAHBAC: Error in LDAP search: %s\n", ldap_err2string(retval)); }

			if(msg != NULL) ldap_msgfree(msg);
		} else {
			index=strstr(values[i], "cn=users");
			if(index && strncmp(values[i], dn, LEN) == 0 ) {
				//printf("MATCH USER %s\n", dn);
				found=1;
			}
		}

	}

	return found;
}

int ipa_check_hbac(char* ldapservers, const char* base, const char* binduser, const char* bindpw, char* fqdn, const char* svcname, const char* username, char* keydb) {
	/* 1. search existing hbac rules for user (memberof=....,cn=hbac,dc=....)
	 * 2. and for each one that is found check if that rule allows until one that does allow, or fail
	 */
	int retval=0;
	int i=0;
	char dn[LEN];
	char hbacbase[LEN];
	int hbacbase_len=0;
	int hbacrule_len=0;
	const char* filter="(objectclass=*)";
	char* attrs[] = { "memberof", NULL } ;
	char **values;
	int ldap_version=LDAP_VERSION3;
	int ldap_sizelimit=1000;
	LDAP* ld=NULL;
	LDAPMessage* msg=NULL;
	LDAPMessage* entry=NULL;
	char* attr=NULL;
	BerElement* ber=NULL;
#ifdef AIX_BUILD
	int sslerror;

	retval = ldap_ssl_client_init(keydb, keydbpw, 0, &sslerror ) ;
	if(retval != LDAP_OPT_SUCCESS) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error initializing ssl client (%d) - %d - %s\n", retval, sslerror, ldap_err2string(sslerror));
		return 0;
	}

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_ssl_init(%s, 636)\n", ldapservers);
	ld = ldap_ssl_init(ldapservers, 636, NULL);
	if(ld == NULL) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error initializing LDAP (%s:636)\n", ldapservers);
		return 0;
	}
#else
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_initialize(&ld, ldapservers)\n");
	retval = ldap_initialize(&ld, ldapservers);
	if(retval != 0) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error initializing LDAP (%s): %d - %s\n", ldapservers, retval, ldap_err2string(retval));
		return 0;
	}
#endif

	// if( ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_DEMAND) != LDAP_OPT_SUCCESS ) {
	if( ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, secure_ldap?LDAP_OPT_X_TLS_HARD:LDAP_OPT_X_TLS_MAY) != LDAP_OPT_SUCCESS ) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error setting TLS to %s mode\n", secure_ldap?"secure":"insecure");
		return 0;
	}

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &ldap_version)\n");
	if( ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &ldap_version) != LDAP_OPT_SUCCESS ) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error setting LDAPv3\n");
		return 0;
	}

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_set_option(ld, LDAP_OPT_SIZELIMIT, &ldap_sizelimit)\n");
	if( ldap_set_option(ld, LDAP_OPT_SIZELIMIT, &ldap_sizelimit) != LDAP_OPT_SUCCESS ) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error setting LDAP sizelimit\n");
		return 0;
	}

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_bind_s(ld, binduser, bindpw, LDAP_AUTH_SIMPLE)) != LDAP_SUCCESS )\n");
	if( (retval = ldap_bind_s(ld, binduser, bindpw, LDAP_AUTH_SIMPLE)) != LDAP_SUCCESS ) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error binding to LDAP: %s\n", ldap_err2string(retval));
		return 0;
	}


// ldapsearch -H ldaps://server/ -Z -D 'cn=directory manager' -W -b uid=...,cn=accounts,cn=users,dc=domain... memberof


	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Creating dn and hbacbase\n");
	// construct the DN that will be used as a base
	if(0 > snprintf(dn, LEN, "uid=%s,cn=users,cn=accounts,%s", (char*)username, (char*)base)) return 0;
	if(0 > snprintf(hbacbase, LEN, ",cn=hbac,%s", (char*)base)) return 0;
	hbacbase_len=strlen(hbacbase);

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_search_s(ld, %s, LDAP_SCOPE_SUBTREE, %s, attrs, 0, &msg)\n",hbacbase, filter);
	if( (retval=ldap_search_s(ld, dn, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg)) != LDAP_SUCCESS) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error in LDAP search: %s\n", ldap_err2string(retval));
		ldap_unbind_s(ld);
		return 0;
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Number of entries: %d\n", ldap_count_entries(ld, msg));

	for(entry = ldap_first_entry(ld, msg); entry != NULL; entry = ldap_next_entry(ld, entry)) {
		// look for all attributes memberof attributes...
		for(attr = ldap_first_attribute(ld, entry, &ber); attr != NULL; attr = ldap_next_attribute(ld, msg, ber)) {
			if( strncmp(attr, "memberof", 8) == 0) {
				values = ldap_get_values(ld, entry, "memberof");
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Number of attributes: %d\n", ldap_count_values(values));
				for(i=0; values[i] != NULL; i++) {
					// ... and if it's an hbac rule (ipaUniqueID=...,cn=hbac,dc=...) check it

					hbacrule_len=strlen(values[i]);
					if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: VALUE(%s), EndsWith(%s)\n", values[i], values[i]+(hbacrule_len-hbacbase_len));
					//	  VALUE starts with 'ipaUniqueID='      and ends in 'cn=hbac,dc=...'
					if ( (strncmp(values[i], "ipaUniqueID=", 12) == 0) && (strncmp(values[i]+(hbacrule_len-hbacbase_len), hbacbase, hbacbase_len) == 0) ) {
						if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING hbac rule: %s\n", values[i]);
						// check the hbac rule
						if( ipa_check_hbac_rule(ld, base, fqdn, svcname, username, values[i]) ) {
							ldap_unbind_s(ld);
							return(1);
						}
					}
				}
			}
			// check if value is in format "memberof: ipaUniqueID=...,cn=hbac,dc=sys,dc=sibs,dc=pt" and if so check that rule
		}
	}

	ldap_unbind_s(ld);
	return(0);
}

int ipa_check_hbac_rule(LDAP* ld, const char* base, char* fqdn, const char* svcname, const char* username, char* hbacbase) {
	int matchuser=0;
	int matchhost=0;
	int matchsvc=0;
	int retval=0;

	int i=0;
	char** values=NULL;

	const char* filter="(ipaEnabledFlag=TRUE)";
	char* attrs[] = { "memberuser", "memberhost", "memberservice", "usercategory", "hostcategory", "servicecategory", NULL } ;

	LDAPMessage* msg=NULL;
	LDAPMessage* entry=NULL;
	char* attr=NULL;
	BerElement* ber=NULL;

// ldapsearch -H ldaps://server/ -Z -D 'cn=directory manager' -W -b ipaUniqueId=cn=hbac,dc=domain... memberuser memberhost memberservice

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: ldap_search_s(ld, %s, LDAP_SCOPE_SUBTREE, %s, attrs, 0, &msg)\n",hbacbase, filter);
	if( (retval=ldap_search_s(ld, hbacbase, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &msg)) != LDAP_SUCCESS) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error in LDAP search: %s\n", ldap_err2string(retval));
		ldap_unbind_s(ld);
		return 0;
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Number of entries: %d\n", ldap_count_entries(ld, msg));

	for(entry = ldap_first_entry(ld, msg); entry != NULL; entry = ldap_next_entry(ld, entry)) {
		for(attr = ldap_first_attribute(ld, entry, &ber); attr != NULL; attr = ldap_next_attribute(ld, msg, ber)) {

			if( strncmp(attr, "usercategory", 12) == 0) {
				values = ldap_get_values(ld, entry, attr);
				for(i=0; values[i] != NULL; i++) {
					if(strncmp(values[i], "all", 3) == 0) matchuser=1;
				}
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING userCategory: %d\n", matchuser);
			}
			if( strncmp(attr, "memberuser", 10) == 0) {
				matchuser = hbac_check_memberuser(ld, base, entry, attr, username);
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING user: %d\n", matchuser);
			}

			if( strncmp(attr, "hostcategory", 12) == 0) {
				values = ldap_get_values(ld, entry, attr);
				for(i=0; values[i] != NULL; i++) {
					if(strncmp(values[i], "all", 3) == 0) matchhost=1;
				}
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING hostCategory: %d\n", matchhost);
			}
			if( strncmp(attr, "memberhost", 10) == 0) {
				matchhost = hbac_check_memberhost(ld, base, entry, attr, fqdn);
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING host: %d\n", matchhost);
			}
			if( strncmp(attr, "servicecategory", 15) == 0) {
				values = ldap_get_values(ld, entry, attr);
				for(i=0; values[i] != NULL; i++) {
					if(strncmp(values[i], "all", 3) == 0) matchsvc=1;
				}
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING serviceCategory: %d\n", matchsvc);
			}
			if( strncmp(attr, "memberservice", 13) == 0) {
				matchsvc = hbac_check_memberservice(ld, base, entry, attr, svcname);
				if(debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: CHECKING service got %d\n", matchsvc);
			}
		}

		if (matchuser && matchhost && matchsvc) {
			return 1;
		}
	}

	return 0;
}

int free_and_return(int retval, char* binduser, char* bindpw, char* fqdn, char* domain, char* base, char* ldapservers, char* keydb) {
	if(binduser) free(binduser);
	if(bindpw) free(bindpw);
	if(fqdn) free(fqdn);
	if(domain) free(domain);
	if(base) free(base);
	if(ldapservers) free(ldapservers);
	if(keydb) free(keydb);
	return retval;
}

int check_exceptions(const char* exceptions_file, const char* username) {
	int len;
	FILE* file=NULL;
	char line[LEN];
	file = secure_open_file(exceptions_file);
	if(!file) {
		syslog(LOG_ERR, "PAM_IPAHBAC: Error opening %s.\n", exceptions_file);
		return 0;
	}

	while(fgets(line, LEN, file)) {
		len = strlen(line);
		if(line[len-1] == '\n')
			line[--len] = 0;
		if(line[len-1] == '\r')
			line[--len] = 0;
		if(0 == strcmp(line, username)) {
			fclose(file);
			return 1;
		}
	}
	fclose(file);
	return 0;
}

/* credentials */
#if defined(SOLARIS_BUILD) || defined(AIX_BUILD)
int pam_sm_acct_mgmt( pam_handle_t *pamh, int flags,int argc, const char **argv ) {
#else
PAM_EXTERN int pam_sm_acct_mgmt( pam_handle_t *pamh, int flags, int argc, const char **argv ) {
#endif
	int retval;
	int opt;
	char thishost[LEN];
	char* fqdn=NULL;
	char* domain=NULL;
	char* binduser=NULL;
	char* bindpw=NULL;
	FILE* bindpwfile=NULL;
	char* base=NULL;
	char* keydb=NULL;
	FILE* keydbfile=NULL;
	char* ldapservers=NULL;
	FILE* optionsfile=NULL;
	FILE* etcpasswd=NULL;
	char* optionstr=NULL;
	char* options[128];
#if defined(SOLARIS_BUILD) || defined(AIX_BUILD)
	char* username=NULL;
	char* svcname=NULL;
	int gotkeydb=0;
	int gotkeydbpw=0;
#endif
#ifdef GNULINUX_BUILD
	const char* username=NULL;
	const char* svcname=NULL;
#endif
	char sysaccount[LEN];
	int gotuser=0;
	int normal_user=0;
	int gotpass=0;
	int gotbase=0;
	int gotservers=0;
	int i=0;

	openlog("pam_ipahbac", LOG_PID, LOG_AUTH);
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: starting user hbac test\n");

	/*
	retval = pam_get_user(pamh, &username, "Username: ");
	if (retval != PAM_SUCCESS || dangerous_str((char*)username)) {
		return PAM_PERM_DENIED;
	}
	*/

	retval = pam_get_item(pamh, PAM_USER, (void*)&username);
	if (retval != PAM_SUCCESS || dangerous_str((char*)username)) {
		return PAM_PERM_DENIED;
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got user %s\n", username);

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: checking if %s is a local user\n", username);
	// allow if it's a local user
	// reusing FILE* variable
	optionsfile=secure_open_file("/etc/passwd");
	if(!optionsfile) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error opening /etc/passwd\n");
		return PAM_PERM_DENIED;
	}

	// reusing char* variable
	optionstr=malloc(LEN);
	memset(optionstr, 0, LEN);
	if(!optionstr) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create optionstr buffer: %s\n", strerror(errno));
		fclose(optionsfile);
		return PAM_PERM_DENIED;
	}

	while( fgets(optionstr, LEN, optionsfile) ) {
		if(strncmp(optionstr,username,strlen(optionstr)-strlen(strchr(optionstr, ':'))) == 0) {
			syslog(LOG_INFO, "PAM_IPAHBAC: allowing local user %s\n", username);
			close(optionsfile);
			free(optionstr);
			return(PAM_SUCCESS);
		}
	}
	close(optionsfile);
	free(optionstr);

	// get service
	retval = pam_get_item(pamh, PAM_SERVICE, (void*)&svcname);
	if (retval != PAM_SUCCESS || dangerous_str((char*)svcname)) {
		return PAM_PERM_DENIED;
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got service %s\n", svcname);

	thishost[LEN-1]='\0';
	gethostname(thishost, LEN-1);
	if(dangerous_str(thishost)) return PAM_PERM_DENIED;
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got host %s\n", thishost);

	optind=0;

#if defined(AIX_BUILD)
	optionsfile=secure_open_file(argv[0]);
	if(!optionsfile) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error opening options from %\n", argv[0]);
		return PAM_PERM_DENIED;
	}

	i=0;
	optionstr=malloc(LEN);
	memset(optionstr, 0, LEN);
	if(!optionstr) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create optionstr buffer: %s\n", strerror(errno));
		fclose(optionsfile);
		return PAM_PERM_DENIED;
	}

	while( fgets(optionstr, LEN, optionsfile) ) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: fgets optionsfile got: %s\n", optionstr);
		optionstr[strlen(optionstr)-1]=0;
		options[i]=optionstr;

		optionstr=malloc(LEN);
		memset(optionstr, 0, LEN);
		if(!optionstr) {
			if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create optionstr buffer: %s\n", strerror(errno));
			fclose(optionsfile);
			return PAM_PERM_DENIED;
		}
		i++;
	}
	free(optionstr);
	options[i]=NULL;

	for(i=0; options[i] != NULL ; i++) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: OPTIONS: i = %d / value = %s\n", i, options[i]);
		if ( (strlen(options[i])>=2) && options[i][0] == '-') {
			switch(options[i][1]) {
			case 'i':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: WARNING insecure ldap connections allowed\n");
				secure_ldap=0;
				break;
			case 'd':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: debug enabled\n");
				debug=1;
				break;
			case 'U':
				normal_user=1;
			case 'u':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing bind user\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				binduser=strndup(options[i]+2, LEN-1);
				if(!binduser) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading binduser %s: %s\n", options[i]+2, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: bind user: %s\n", binduser);
				gotuser=1;
				break;
			case 'P':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing bind password file\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				bindpwfile=secure_open_file(options[i]+2);
				if(!bindpwfile) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error opening bindpw from %s: %s\n", options[i]+2, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				bindpw=malloc(LEN);
				if(!bindpw) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create bindpw buffer: %s\n", strerror(errno));
					fclose(bindpwfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				memset(bindpw, 0, LEN);
				if(!fgets(bindpw, LEN, bindpwfile)) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading bindpw from %s: %s\n", options[i]+2, strerror(errno));
					fclose(bindpwfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				fclose(bindpwfile);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a bind password from a file\n");
				gotpass=1;
				break;
			case 'b':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing ldap base\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				base=strndup(options[i]+2, LEN-1);
				if(!base) {
					if (debug) syslog(LOG_DEBUG,"PAM_IPAHBAC: Error reading base %s: %s\n", options[i]+2, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got an ldap base: %s\n", base);
				gotbase=1;
				break;
			case 'l':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing ldap server list\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				ldapservers=strndup(options[i]+2, LEN-1);
				if(!ldapservers) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading ldapservers %s: %s\n", options[i]+2, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				int k;
				for(k=0;ldapservers[k] != NULL; k++) if ( ldapservers[k] == ',' ) ldapservers[k]=' ';
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got an ldap serverlist: [ %s ]\n", ldapservers);
				gotservers=1;
				break;
			case 'k':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing keydb file path: %s\n",options[i]+2);
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				keydb=strndup(options[i]+2, LEN-1);
				if(!keydb) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error keydb file path: %s\n", strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a keydb path: [ %s ]\n", keydb);
				gotkeydb=1;
				break;
			case 'K':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing keydb password file\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				keydbfile=secure_open_file(options[i]+2);
				if(!keydbfile) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading keydb pass from %s\n", options[i]+2);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				keydbpw=malloc(LEN);
				if(!keydbpw) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create bindpw buffer: %s\n", strerror(errno));
					fclose(keydbfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				memset(keydbpw, 0, LEN);
				if(!fgets(keydbpw, LEN, keydbfile)) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading bindpw from %s: %s\n", options[i]+2, strerror(errno));
					fclose(keydbfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				fclose(keydbfile);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a keydb password from a file\n");
				gotkeydbpw=1;
				break;
			case 'x':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing user check exclusions file\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: checking user check exclusions\n");
				if(check_exceptions(options[i]+2, username) ) {
					return free_and_return(PAM_SUCCESS, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: user not excluded from hbac\n");
				break;
			case 'D':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing domain\n");
				if(dangerous_str(options[i]+2)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				domain=strndup(options[i]+2, LEN-1);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a domain: %s\n", domain);
				break;
			}
		}
	}
#else
	while( (opt = getopt(argc, (char * const*)argv, "id:k:K:U:u:P:b:l:x:D:") ) != -1 ) {
		if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: while cycle for opt %c\n", opt);
		switch(opt) {
			case 'i':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: WARNING insecure ldap connections allowed\n");
				secure_ldap=0;
				break;
			case 'd':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: debug enabled\n");
				debug=1;
				break;
			case 'U':
				normal_user=1;
			case 'u':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing bind user\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				binduser=strndup(optarg, LEN-1);
				if(!binduser) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading binduser %s: %s\n", optarg, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: bind user: %s\n", binduser);
				gotuser=1;
				break;
			case 'P':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing bind password file\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				bindpwfile=secure_open_file(optarg);
				if(!bindpwfile) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error opening bindpw from %s\n", optarg);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				bindpw=malloc(LEN);
				if(!bindpw) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create bindpw buffer: %s\n", strerror(errno));
					fclose(bindpwfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				memset(bindpw, 0, LEN);
				if(!fgets(bindpw, LEN, bindpwfile)) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading bindpw from %s: %s\n", optarg, strerror(errno));
					fclose(bindpwfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				fclose(bindpwfile);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a bind password from a file\n");
				gotpass=1;
				break;
			case 'b':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing ldap base\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				base=strndup(optarg, LEN-1);
				if(!base) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading base %s: %s\n", optarg, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got an ldap base: %s\n", base);
				gotbase=1;
				break;
			case 'l':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing ldap server list\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				ldapservers=strndup(optarg, LEN-1);
				if(!ldapservers) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading ldapservers %s: %s\n", optarg, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
#ifdef AIX_BUILD
				//int i;
				for(i=0;ldapservers[i] != NULL; i++) if ( ldapservers[i] == ',' ) ldapservers[i]=' ';
#endif
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got an ldap serverlist: [ %s ]\n", ldapservers);
				gotservers=1;
				break;
			case 'k':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing keydb file path\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				keydb=strndup(optarg, LEN-1);
				if(!keydb) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error keydb file path: %s\n", strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a keydb path: [ %s ]\n", keydb);
				gotkeydb=1;
				break;
			case 'K':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing keydb password file\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				keydbfile=secure_open_file(optarg);
				if(!keydbfile) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading keydb pass from %s: %s\n", optarg, strerror(errno));
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				keydbpw=malloc(LEN);
				if(!keydbpw) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Not enough memory to create bindpw buffer: %s\n", strerror(errno));
					fclose(keydbfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				memset(keydbpw, 0, LEN);
				if(!fgets(keydbpw, LEN, keydbfile)) {
					if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: Error reading bindpw from %s: %s\n", optarg, strerror(errno));
					fclose(keydbfile);
					return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				fclose(keydbfile);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a keydb password from a file\n");
				gotkeydbpw=1;
				break;
			case 'x':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing user check exclusions file\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: checking user check exclusions\n");
				if(check_exceptions(optarg, username) ) {
					return free_and_return(PAM_SUCCESS, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				}
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: user not excluded from hbac\n");
				break;
			case 'D':
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: parsing domain\n");
				if(dangerous_str(optarg)) return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
				domain=strndup(optarg, LEN-1);
				if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: got a domain: %s\n", domain);
				break;
		}
	}
#endif

	if(strchr(thishost,'.')) {
		fqdn=strndup(thishost, LEN-1);
	} else {
		fqdn=(char*)malloc(strlen(thishost)+strlen(domain)+2);
		retval = snprintf(fqdn, LEN-1, "%s.%s", thishost, domain);
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: fqdn host: %s\n", fqdn);

	if( ! (gotuser && gotpass && gotbase && gotservers ) ) {
		syslog(LOG_AUTH|LOG_ERR, "PAM_IPAHBAC: ERROR: missing -u/U, P, -b or -l parameters (%d,%d,%d,%d). Please RTFM.\n", gotuser, gotpass, gotbase, gotservers);
		return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
	}

	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: generating ldap bind dn\n", fqdn);
	if(normal_user) {
		if( 0 > snprintf(sysaccount, LEN-1, "uid=%s,cn=users,cn=accounts,%s", binduser, base) ) {
			syslog(LOG_ERR,"PAM_IPAHBAC: ERROR: failure defining the account for %s in %s\n", binduser, base);
			return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
		}
	} else {
		if( 0 > snprintf(sysaccount, LEN-1, "uid=%s,cn=sysaccounts,cn=etc,%s", binduser, base) ) {
			syslog(LOG_ERR,"PAM_IPAHBAC: ERROR: failure defining the sysaccount for %s in %s\n", binduser, base);
			return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
		}
	}
	if (debug) syslog(LOG_DEBUG, "PAM_IPAHBAC: bind dn: %s\n", sysaccount);

	if(debug) {
/*
		printf("Hostname: %s\n", thishost);
		printf("Binduser: %s\n", sysaccount);
		//printf("Bindpw: %s\n", bindpw);
		printf("Base: %s\n", base);
		printf("LDAP Servers: %s\n", ldapservers);
		printf("ipa_check_hbac(%s, %s, %s, %s, %s, %s, %s, %s)\n", ldapservers, base, sysaccount, bindpw, fqdn, svcname, username, keydb);
*/
		syslog(LOG_DEBUG, "PAM_IPAHBAC: ipa_check_hbac(%s, %s, %s, %s, %s, %s, %s)\n", ldapservers, base, sysaccount, fqdn, svcname, username, keydb);
	}

	if ( (retval = ipa_check_hbac(ldapservers, base, sysaccount, bindpw, fqdn, svcname, username, keydb)) > 0 ) {
		if (debug) syslog(LOG_AUTH|LOG_INFO, "PAM_IPAHBAC: %d = ipa_check_hbac(%s, %s, %s, %s, %s, %s, %s)\n", retval, ldapservers, base, sysaccount, fqdn, svcname, username, keydb);
		syslog(LOG_AUTH|LOG_INFO, "PAM_IPAHBAC: user authorized %s\n", username);
		return free_and_return(PAM_SUCCESS, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
	} else {
		syslog(LOG_AUTH|LOG_WARNING, "PAM_IPAHBAC: user unauthorized: %s had no valid HBAC rule for this host\n", username);
		return free_and_return(PAM_PERM_DENIED, binduser, bindpw, fqdn, domain, base, ldapservers, keydb);
	}
}
