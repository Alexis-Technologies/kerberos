import kerberos = require('@alexify/kerberos');
import relations = require('@alexify/kerberos/relations');

const engine: kerberos.Kerberos = new kerberos.Kerberos([], []);
const resolver = new relations.RelationResolver({ schema: { relationSchema: { definitions: { user: {} } } } });

export = { engine, resolver };
