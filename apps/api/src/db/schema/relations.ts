import { defineRelations } from 'drizzle-orm';
import { users } from './users';
import { organizations, orgMembers } from './organizations';
import { projects } from './projects';

export const relations = defineRelations(
  { users, organizations, orgMembers, projects },
  (r) => ({
    users: {
      memberships: r.many.orgMembers(),
    },

    organizations: {
      members: r.many.orgMembers(),
      projects: r.many.projects(),
    },

    orgMembers: {
      user: r.one.users({
        from: r.orgMembers.userId,
        to: r.users.id,
      }),
      organization: r.one.organizations({
        from: r.orgMembers.orgId,
        to: r.organizations.id,
      }),
    },

    projects: {
      organization: r.one.organizations({
        from: r.projects.orgId,
        to: r.organizations.id,
      }),
    },
  }),
);
