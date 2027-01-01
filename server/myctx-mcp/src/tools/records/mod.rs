mod links;
mod manage;
mod read;
mod save;

pub(crate) use crate::tools::records::links::manage_record_links;
pub(crate) use crate::tools::records::manage::manage_record;
pub(crate) use crate::tools::records::read::get_record;
pub(crate) use crate::tools::records::save::save_record;
