mod links;
mod manage;
mod read;
mod save;

pub use self::links::manage_record_links;
pub use self::manage::manage_record;
pub use self::read::get_record;
pub use self::save::save_record;
